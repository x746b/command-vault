"""Offline, nonexecuting normalization of the PayloadsAllTheThings Markdown corpus.

Payloads are kept as searchable evidence text only. Nothing is extracted as a
command or script, because payload fragments are not tool invocations.
"""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
from urllib.parse import quote

from pydantic import ValidationError

from ..models import ResearchManifest
from ..research import _decode_utf8, _read_bundle_file, _validate_limit, load_research_bundle
from .exploitgym import _directory_root, _publish


SOURCE_NAME = 'payloadsallthethings'
DOCUMENT_KIND = 'payload-reference'
_REPOSITORY_URL = 'https://github.com/swisskyrepo/PayloadsAllTheThings'
# Link stubs pointing at a separate project; underscore/dot directories are
# repository furniture and are skipped by name.
_EXCLUDED_TOPICS = frozenset({'Methodology and Resources'})
_DROPPED_SECTIONS = frozenset({'summary', 'table of contents', 'references', 'reference', 'labs', 'lab'})
# Sections shorter than the evidence chunker's minimum would silently vanish.
_MIN_SECTION_CHARS = 30
# Common search vocabulary absent from the upstream directory name.
_TOPIC_ALIASES = {
    'CORS Misconfiguration': 'Cross-Origin Resource Sharing',
    'Client Side Path Traversal': 'CSPT',
    'Command Injection': 'RCE',
    'Cross-Site Request Forgery': 'CSRF',
    'Directory Traversal': 'Path Traversal, LFI',
    'File Inclusion': 'LFI, RFI',
    'Insecure Direct Object References': 'IDOR',
    'JSON Web Token': 'JWT',
    'NoSQL Injection': 'NoSQLi',
    'Request Smuggling': 'HTTP desync',
    'SQL Injection': 'SQLi',
    'Server Side Include Injection': 'SSI, ESI',
    'Server Side Request Forgery': 'SSRF',
    'Server Side Template Injection': 'SSTI',
    'Upload Insecure Files': 'File Upload',
    'Web Sockets': 'WebSocket',
    'XS-Leak': 'Cross-Site Leaks',
    'XSS Injection': 'Cross-Site Scripting',
    'XXE Injection': 'XML External Entity',
}


@dataclass(frozen=True)
class PayloadsAdapterReport:
    """Aggregate counts only; callers must not expose temporary paths."""

    bundles: tuple[Path, ...]
    topics: int
    sections: int
    dropped_sections: int
    padded_sections: int
    empty_files: int


def _slug(value):
    return re.sub(r'[^a-z0-9]+', '-', value.lower()).strip('-')


def parse_sections(text):
    """Return (heading trail, body) pairs, ignoring heading syntax inside fences.

    Fence handling deliberately matches documents.sections(), which later reads
    the normalized document: a mismatch would misplace section boundaries.
    """
    result, trail, lines, fence = [], [], [], None

    def flush():
        result.append((tuple(part for part in trail if part), '\n'.join(lines).strip('\n')))
        lines.clear()

    for line in text.splitlines():
        stripped = line.strip()
        marker = re.match(r'^(`{3,}|~{3,})', stripped)
        if marker:
            current = marker.group(1)
            if fence is None:
                fence = current
            elif current[0] == fence[0] and len(current) >= len(fence):
                fence = None
        heading = re.match(r'^(#{1,6})\s+(.+?)\s*#*$', stripped) if fence is None else None
        if heading is None:
            lines.append(line)
            continue
        flush()
        level = len(heading.group(1))
        del trail[level - 1:]
        trail.extend([''] * (level - 1 - len(trail)))
        trail.append(heading.group(2))
    flush()
    if fence is not None:
        raise ValueError('Payload document contains an unterminated code fence')
    return result


class PayloadsAllTheThingsAdapter:
    """Build one bundle per Markdown file from a pinned offline checkout."""

    def __init__(self, repository_root, revision, *, max_input_bytes=4_194_304):
        if not isinstance(revision, str) or not re.fullmatch(r'[0-9a-f]{40}', revision):
            raise ValueError('Revision must be exactly 40 lowercase hexadecimal characters')
        _validate_limit(max_input_bytes, 'max_input_bytes')
        self.repository_root = _directory_root(repository_root)
        self.revision = revision
        self.max_input_bytes = max_input_bytes

    def _discover(self):
        """List topic Markdown files in stable order; symlinks are never followed."""
        found = []
        for topic in sorted(self.repository_root.iterdir()):
            if (topic.is_symlink() or not topic.is_dir() or topic.name[0] in '._'
                    or topic.name in _EXCLUDED_TOPICS):
                continue
            for current, directories, files in os.walk(topic, followlinks=False):
                directories.sort()
                for name in sorted(files):
                    path = Path(current) / name
                    if name.lower().endswith('.md') and not path.is_symlink():
                        found.append(path.relative_to(self.repository_root))
        if not found:
            raise ValueError('No payload topics found in the repository')
        return found

    @staticmethod
    def _names(relative):
        topic = relative.parts[0]
        inner = list(relative.with_suffix('').parts[1:])
        if inner[-1].lower() == 'readme':
            inner.pop()
        alias = _TOPIC_ALIASES.get(topic)
        root = f'{topic} ({alias})' if alias else topic
        return ' > '.join([root, *inner]), _slug(' '.join([topic, *inner]))

    def _document(self, root, text):
        output, counts = [f'# {root}', ''], {'sections': 0, 'dropped': 0, 'padded': 0}
        for trail, body in parse_sections(text):
            if not body.strip():
                continue
            names = [part.strip().lower().rstrip(':') for part in trail]
            # Tool link lists outrank payloads in search; keep only tool
            # sections that show actual usage in a code block.
            links_only = 'tools' in names and not re.search(r'(?m)^\s*(?:```|~~~)', body)
            if links_only or any(name in _DROPPED_SECTIONS for name in names):
                counts['dropped'] += 1
                continue
            # The level-one heading restates the file topic already in root.
            title = ' > '.join([root, *trail[1:]])
            if len(body.strip()) < _MIN_SECTION_CHARS:
                body = f'{body}\n\nTopic: {title}'
                counts['padded'] += 1
            output.extend([f'## {title}', '', body, ''])
            counts['sections'] += 1
        return '\n'.join(output), counts

    def _manifest(self, relative, external_id, title):
        upstream = f'{_REPOSITORY_URL}/blob/{self.revision}/{quote(relative.as_posix())}'
        data = {
            'schema_version': 1,
            'source': {
                'name': SOURCE_NAME, 'revision': self.revision, 'upstream_url': upstream,
                'homepage': _REPOSITORY_URL, 'repository_url': _REPOSITORY_URL, 'license_expression': 'MIT',
            },
            'external_id': external_id, 'domain': 'web', 'project': title,
            'document_kind': DOCUMENT_KIND, 'source_path': relative.as_posix(),
            'source_metadata': {'topic': relative.parts[0],
                                'copyright': 'Copyright (c) 2019 Swissky and contributors'},
        }
        try:
            return ResearchManifest.model_validate(data)
        except ValidationError:
            raise ValueError('Payload metadata does not satisfy the research manifest schema') from None

    def _prepare(self):
        prepared, topics = [], set()
        totals = {'sections': 0, 'dropped': 0, 'padded': 0, 'empty': 0}
        root_fd = os.open(self.repository_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for relative in self._discover():
                data = _read_bundle_file(self.repository_root, root_fd, relative.as_posix(),
                                         limit=self.max_input_bytes, label='Payload document')
                title, external_id = self._names(relative)
                document, counts = self._document(title, _decode_utf8(data, 'Payload document'))
                for key, value in counts.items():
                    totals[key] += value
                if not counts['sections']:
                    totals['empty'] += 1
                    continue
                topics.add(relative.parts[0])
                prepared.append((external_id, self._manifest(relative, external_id, title), document))
        finally:
            os.close(root_fd)
        names = [name for name, _manifest, _document in prepared]
        if not all(names) or len(names) != len(set(names)):
            raise ValueError('Payload bundle names are empty or collide')
        return prepared, len(topics), totals

    def build(self, output_root):
        """Create one bundle per document, never replacing an existing bundle."""
        prepared, topics, totals = self._prepare()
        output = _directory_root(output_root, create=True)
        if any(os.path.lexists(output / name) for name, _manifest, _document in prepared):
            raise ValueError('Payload output already exists')
        output_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        bundles = []
        try:
            for name, manifest, document in prepared:
                temporary = Path(tempfile.mkdtemp(prefix='.payloads-', dir=output))
                try:
                    (temporary / 'manifest.json').write_text(
                        json.dumps(manifest.model_dump(mode='json', by_alias=True), sort_keys=True,
                                   indent=2, ensure_ascii=False, allow_nan=False) + '\n', encoding='utf-8')
                    (temporary / 'document.md').write_text(document, encoding='utf-8')
                    load_research_bundle(temporary)
                    _publish(temporary, output / name, output_fd)
                finally:
                    if temporary.exists():
                        shutil.rmtree(temporary)
                bundles.append(output / name)
        finally:
            os.close(output_fd)
        return PayloadsAdapterReport(tuple(bundles), topics, totals['sections'], totals['dropped'],
                                     totals['padded'], totals['empty'])
