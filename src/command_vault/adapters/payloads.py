"""Offline, nonexecuting normalization of the PayloadsAllTheThings Markdown corpus.

Payloads are kept as searchable evidence text only. Nothing is extracted as a
command or script, because payload fragments are not tool invocations.
"""

import os
from pathlib import Path
import re

from .markdown_reference import MarkdownReferenceAdapter, _slug


# Link stubs pointing at a separate project; underscore/dot directories are
# repository furniture and are skipped by name.
_EXCLUDED_TOPICS = frozenset({'Methodology and Resources'})
_DROPPED_SECTIONS = frozenset({'summary', 'table of contents', 'references', 'reference', 'labs', 'lab'})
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


class PayloadsAllTheThingsAdapter(MarkdownReferenceAdapter):
    """Build one bundle per topic Markdown file from a pinned offline checkout."""

    source_name = 'payloadsallthethings'
    document_kind = 'payload-reference'
    repository_url = 'https://github.com/swisskyrepo/PayloadsAllTheThings'
    domain = 'web'
    license_expression = 'MIT'
    copyright_notice = 'Copyright (c) 2019 Swissky and contributors'
    dropped_sections = _DROPPED_SECTIONS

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

    def _names(self, relative, text):
        topic = relative.parts[0]
        inner = list(relative.with_suffix('').parts[1:])
        if inner[-1].lower() == 'readme':
            inner.pop()
        alias = _TOPIC_ALIASES.get(topic)
        root = f'{topic} ({alias})' if alias else topic
        return ' > '.join([root, *inner]), _slug(' '.join([topic, *inner])), topic

    def _keep(self, names, body):
        # Tool link lists outrank payloads in search; keep only tool sections
        # that show actual usage in a code block.
        links_only = 'tools' in names and not re.search(r'(?m)^\s*(?:```|~~~)', body)
        return not links_only and super()._keep(names, body)
