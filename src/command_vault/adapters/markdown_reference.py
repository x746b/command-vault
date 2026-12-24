"""Shared offline normalization for Markdown reference repositories.

Content is kept as searchable evidence text only. Nothing is executed, and no
commands or scripts are extracted.
"""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import quote

from pydantic import ValidationError

from ..models import ResearchManifest
from ..research import _decode_utf8, _read_bundle_file, _validate_limit, load_research_bundle
from .exploitgym import _directory_root, _publish


# Sections shorter than the evidence chunker's minimum would silently vanish.
_MIN_SECTION_CHARS = 30


@dataclass(frozen=True)
class MarkdownReferenceReport:
    """Aggregate counts only; callers must not expose temporary paths."""

    bundles: tuple[Path, ...]
    topics: int
    sections: int
    dropped_sections: int
    padded_sections: int
    empty_files: int

    def summary(self):
        """JSON-safe counts without source content or paths."""
        return {
            'bundle_count': len(self.bundles), 'topics': self.topics, 'sections': self.sections,
            'dropped_sections': self.dropped_sections, 'padded_sections': self.padded_sections,
            'empty_files': self.empty_files,
        }


def _git(repository, *arguments):
    result = subprocess.run(['git', '-C', str(repository), *arguments],
                            capture_output=True, text=True, check=False)
    if result.returncode:
        raise ValueError('Repository must be a readable git checkout')
    return result.stdout.strip()


def verify_checkout(repository, revision):
    """The recorded revision must describe the bytes actually read."""
    if _git(repository, 'rev-parse', 'HEAD') != revision:
        raise ValueError('Repository HEAD does not match the requested revision')
    if _git(repository, 'status', '--porcelain'):
        raise ValueError('Repository checkout contains local changes')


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
        raise ValueError('Reference document contains an unterminated code fence')
    return result


class MarkdownReferenceAdapter:
    """Build one bundle per selected Markdown file from a pinned offline checkout.

    Subclasses declare the source and decide which files and sections to keep.
    """

    source_name = repository_url = document_kind = domain = license_expression = copyright_notice = None
    dropped_sections = frozenset()

    def __init__(self, repository_root, revision, *, max_input_bytes=4_194_304):
        if not isinstance(revision, str) or not re.fullmatch(r'[0-9a-f]{40}', revision):
            raise ValueError('Revision must be exactly 40 lowercase hexadecimal characters')
        _validate_limit(max_input_bytes, 'max_input_bytes')
        self.repository_root = _directory_root(repository_root)
        self.revision = revision
        self.max_input_bytes = max_input_bytes

    def _discover(self):
        """Return repository-relative Markdown paths in stable order."""
        raise NotImplementedError

    def _names(self, relative, text):
        """Return (document title, external ID, topic) for one file."""
        raise NotImplementedError

    def _keep(self, names, body):
        """Decide whether a section with this lower-case heading trail is kept."""
        return not any(name in self.dropped_sections for name in names)

    def _clean(self, text):
        """Normalize source markup before sections are read."""
        return text

    def _document(self, root, text):
        output, counts = [f'# {root}', ''], {'sections': 0, 'dropped': 0, 'padded': 0}
        for trail, body in parse_sections(text):
            if not body.strip():
                continue
            if not self._keep([part.strip().lower().rstrip(':') for part in trail], body):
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

    def _manifest(self, relative, external_id, title, topic):
        upstream = f'{self.repository_url}/blob/{self.revision}/{quote(relative.as_posix())}'
        data = {
            'schema_version': 1,
            'source': {
                'name': self.source_name, 'revision': self.revision, 'upstream_url': upstream,
                'homepage': self.repository_url, 'repository_url': self.repository_url,
                'license_expression': self.license_expression,
            },
            'external_id': external_id, 'domain': self.domain, 'project': title,
            'document_kind': self.document_kind, 'source_path': relative.as_posix(),
            'source_metadata': {'topic': topic, 'copyright': self.copyright_notice},
        }
        try:
            return ResearchManifest.model_validate(data)
        except ValidationError:
            raise ValueError('Reference metadata does not satisfy the research manifest schema') from None

    def _prepare(self):
        prepared, topics = [], set()
        totals = {'sections': 0, 'dropped': 0, 'padded': 0, 'empty': 0}
        root_fd = os.open(self.repository_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for relative in self._discover():
                data = _read_bundle_file(self.repository_root, root_fd, relative.as_posix(),
                                         limit=self.max_input_bytes, label='Reference document')
                text = self._clean(_decode_utf8(data, 'Reference document'))
                title, external_id, topic = self._names(relative, text)
                document, counts = self._document(title, text)
                for key, value in counts.items():
                    totals[key] += value
                if not counts['sections']:
                    totals['empty'] += 1
                    continue
                topics.add(topic)
                prepared.append((external_id, self._manifest(relative, external_id, title, topic), document))
        finally:
            os.close(root_fd)
        names = [name for name, _manifest, _document in prepared]
        if not all(names) or len(names) != len(set(names)):
            raise ValueError('Reference bundle names are empty or collide')
        return prepared, len(topics), totals

    def build(self, output_root):
        """Create one bundle per document, never replacing an existing bundle."""
        prepared, topics, totals = self._prepare()
        output = _directory_root(output_root, create=True)
        if any(os.path.lexists(output / name) for name, _manifest, _document in prepared):
            raise ValueError('Reference output already exists')
        output_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        bundles = []
        try:
            for name, manifest, document in prepared:
                temporary = Path(tempfile.mkdtemp(prefix='.reference-', dir=output))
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
        return MarkdownReferenceReport(tuple(bundles), topics, totals['sections'], totals['dropped'],
                                     totals['padded'], totals['empty'])
