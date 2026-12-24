"""Offline, nonexecuting normalization of the Misconfiguration Manager attack techniques.

Only attack techniques are imported. Defense and detection guidance changes the
question being answered and stays upstream.
"""

import html
import re

from .markdown_reference import MarkdownReferenceAdapter, _slug


_TECHNIQUE = re.compile(r'(?:COERCE|CRED|ELEVATE|EXEC|RECON|TAKEOVER)-[0-9]+')
_INDEX = 'README.md'
# The product has several names, and techniques rarely repeat them.
_PRODUCT = 'SCCM, MECM, ConfigMgr'


class MisconfigurationManagerAdapter(MarkdownReferenceAdapter):
    """Build one bundle per SCCM attack technique plus the technique index."""

    source_name = 'misconfiguration-manager'
    document_kind = 'technique-reference'
    repository_url = 'https://github.com/subat0mik/Misconfiguration-Manager'
    domain = 'active-directory'
    license_expression = 'GPL-3.0'
    copyright_notice = 'Misconfiguration Manager contributors'
    dropped_sections = frozenset({
        'mitre att&ck ttps', 'mitre att&ck tactics', 'att&ck ttps', 'defensive ids',
        'linked defensive ids', 'references',
    })

    def _discover(self):
        """List technique descriptions in stable order; symlinks are never followed."""
        root = self.repository_root / 'attack-techniques'
        found = []
        for tactic in sorted(root.iterdir()) if root.is_dir() and not root.is_symlink() else []:
            if tactic.name == _INDEX and tactic.is_file() and not tactic.is_symlink():
                found.append(tactic.relative_to(self.repository_root))
            if tactic.is_symlink() or not tactic.is_dir():
                continue
            for technique in sorted(tactic.iterdir()):
                if technique.is_symlink() or not technique.is_dir() or not _TECHNIQUE.fullmatch(technique.name):
                    continue
                files = [path for path in sorted(technique.iterdir())
                         if path.name.lower() == f'{technique.name.lower()}_description.md' and not path.is_symlink()]
                if len(files) != 1:
                    raise ValueError('Each SCCM technique must have exactly one description')
                found.append(files[0].relative_to(self.repository_root))
        if not any(path.name != _INDEX for path in found):
            raise ValueError('No SCCM techniques found in the repository')
        return found

    def _clean(self, text):
        # Upstream writes IDs with a non-breaking hyphen entity, which would
        # make CRED-1 unsearchable. Fenced examples contain no such entities.
        text = re.sub(r'&#x2011;|&emsp;', lambda match: html.unescape(match[0]), text)
        text = text.replace('\u2011', '-').replace('\u2003', '')
        # Relative links do not resolve inside the vault; keep their labels.
        return re.sub(r'\[([^\]\n]+)\]\(\.{1,2}/[^)\n]*\)', r'\1', text)

    def _names(self, relative, text):
        if relative.name == _INDEX:
            return f'SCCM attack technique index ({_PRODUCT})', 'technique-index', 'INDEX'
        technique, tactic = relative.parts[-2], relative.parts[-3]
        match = re.search(r'(?m)^##\s+Description\s*\n+([^\n#]+)', text)
        if match is None:
            raise ValueError('SCCM technique has no description')
        # Links in a description would break the heading path.
        summary = re.sub(r'\[([^\]]+)\]\([^)]*\)', r'\1', match[1]).strip().rstrip('.')
        return f'{technique}: {summary} ({_PRODUCT})', _slug(technique), tactic
