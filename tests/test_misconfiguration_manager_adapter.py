"""Misconfiguration Manager (SCCM) adapter and its shared search behaviour."""

import importlib.util
import json
from pathlib import Path
import subprocess

import pytest

from command_vault.adapters.misconfiguration_manager import MisconfigurationManagerAdapter
from command_vault.database import Database
from command_vault.documents import knowledge_chunks
from command_vault.knowledge import Knowledge
from command_vault.research import load_research_bundle
from command_vault.research_indexer import ResearchIndexer


ROOT = Path(__file__).resolve().parents[1]
REVISION = '3' * 40
CRED = '''# CRED-1

## Description
Retrieve orchard secrets from [boot](https://example.org) media.

## MITRE ATT&CK TTPs
- [TA0006](https://attack.example.org/) - Credential Access

## Requirements
- Reachable distribution point

## Summary
See [CRED&#x2011;2](../CRED-2/cred-2_description.md) and [upstream](https://example.org/keep).

## Defensive IDs
- [PREVENT-6: Strong password](../../../defense-techniques/PREVENT/PREVENT-6/prevent-6_description.md)

## Examples
```
# orchard example heading inside a fence
tool.py 2 10.0.0.1
```

## References
- Author, [Title](https://example.org)
'''


@pytest.fixture
def repository(tmp_path):
    root = tmp_path / 'repository'
    files = {
        'README.md': '# Project\n\nNot imported.',
        'attack-techniques/_attack-template.md': '# CODENAME-X\n\n## Description\nTemplate.',
        'attack-techniques/README.md': '| [CRED&#x2011;1](./CRED/CRED-1/cred-1_description.md) | PXE | Unauthenticated |\n',
        'attack-techniques/CRED/CRED-1/cred-1_description.md': CRED,
        'attack-techniques/TAKEOVER/TAKEOVER-9/TAKEOVER-9_description.md':
            '# TAKEOVER-9\n\n## Description\nOrchard takeover through linked servers\n\n## Impact\nFull control of the orchard hierarchy.\n',
        'attack-techniques/TAKEOVER/_takeover-techniques-list.md': '# List\n\nDuplicate of the index.',
        'defense-techniques/PREVENT/PREVENT-6/prevent-6_description.md': '# PREVENT-6\n\n## Description\nDefence.',
    }
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _build(repository, output, revision=REVISION):
    return MisconfigurationManagerAdapter(repository, revision).build(output)


def test_build_selects_attack_techniques_and_normalizes(repository, tmp_path):
    report = _build(repository, tmp_path / 'bundles')
    assert sorted(path.name for path in report.bundles) == ['cred-1', 'takeover-9', 'technique-index']
    loaded = load_research_bundle(tmp_path / 'bundles' / 'cred-1')
    manifest, document = loaded.manifest, loaded.document
    assert (manifest.document_kind, manifest.domain) == ('technique-reference', 'active-directory')
    assert manifest.source.license_expression == 'GPL-3.0' and manifest.source.revision == REVISION
    root = 'CRED-1: Retrieve orchard secrets from boot media (SCCM, MECM, ConfigMgr)'
    assert document.startswith(f'# {root}\n')
    sections = {chunk['section'] for chunk in knowledge_chunks(document)}
    assert sections == {f'{root} > {name}' for name in ('Description', 'Requirements', 'Summary', 'Examples')}
    # Entity hyphens become searchable; relative links keep only their label.
    assert 'See CRED-2 and [upstream](https://example.org/keep).' in document
    assert '# orchard example heading inside a fence\ntool.py 2 10.0.0.1' in document
    assert 'PREVENT-6' not in document and 'TA0006' not in document
    assert '| CRED-1 | PXE |' in load_research_bundle(tmp_path / 'bundles' / 'technique-index').document


def test_missing_or_ambiguous_descriptions_are_rejected(repository, tmp_path):
    technique = repository / 'attack-techniques/CRED/CRED-1'
    (technique / 'cred-1_description.md').write_text('# CRED-1\n\n## Summary\nNo description here.\n')
    with pytest.raises(ValueError, match='no description'):
        _build(repository, tmp_path / 'one')
    (technique / 'cred-1_description.md').unlink()
    with pytest.raises(ValueError, match='exactly one description'):
        _build(repository, tmp_path / 'two')
    with pytest.raises(ValueError, match='No SCCM techniques'):
        _build(tmp_path, tmp_path / 'three')


def test_wrapper_requires_matching_checkout(repository, tmp_path, capsys):
    def git(*arguments):
        return subprocess.run(['git', '-C', str(repository), '-c', 'user.name=t', '-c', 'user.email=t@example.org',
                               *arguments], check=True, capture_output=True, text=True).stdout.strip()
    git('init', '-q')
    git('add', '-A')
    git('commit', '-qm', 'fixture')
    spec = importlib.util.spec_from_file_location('build_sccm_bundles', ROOT / 'scripts/build_sccm_bundles.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    with pytest.raises(ValueError, match='HEAD'):
        builder.build_bundles(repository, REVISION, tmp_path / 'bundles')
    builder.main(['--repository', str(repository), '--revision', git('rev-parse', 'HEAD'),
                  '--output', str(tmp_path / 'bundles')])
    assert json.loads(capsys.readouterr().out)['bundle_count'] == 3


@pytest.fixture
def knowledge(repository, tmp_path):
    for number in range(2, 8):
        path = repository / f'attack-techniques/CRED/CRED-{number}/cred-{number}_description.md'
        path.parent.mkdir()
        path.write_text(f'# CRED-{number}\n\n## Description\norchard orchard variant {number} of the technique\n')
    _build(repository, tmp_path / 'bundles')
    db = Database(str(tmp_path / 'vault.db'))
    with db.transaction(), db._get_connection() as conn:
        for number in range(1, 4):
            conn.execute('INSERT INTO writeups (id,filename,filepath,writeup_type) VALUES (?,?,?,?)',
                         (number, f'box{number}.md', f'/box{number}.md', 'box'))
            conn.execute('INSERT INTO writeup_chunks (writeup_id,section,content,chunk_index) VALUES (?,?,?,?)',
                         (number, 'Notes', f'orchard sccm note {number} ' + 'filler words ' * 60, 0))
    ResearchIndexer(db).index_directory(tmp_path / 'bundles')
    return Knowledge(db)


def _types(page):
    return [hit.source.writeup_type for hit in page.results]


def test_general_queries_exclude_product_references(knowledge):
    assert set(_types(knowledge.search('orchard', limit=100, max_chars=20000))) == {'box'}
    # Explicit scopes always reach them.
    assert 'research' in _types(knowledge.search('orchard', writeup_type='research'))
    assert set(_types(knowledge.search('orchard', source_name='misconfiguration-manager'))) == {'research'}


@pytest.mark.parametrize('query, options', [
    ('orchard SCCM', {}), ('orchard', {'required_terms': ['MECM']}), ('CRED-3', {}), ('ConfigMgr orchard', {}),
])
def test_product_queries_include_product_references(knowledge, query, options):
    assert 'research' in _types(knowledge.search(query, **options))


def test_product_references_share_results_and_flag_partial_writeups(knowledge):
    assert _types(knowledge.search('orchard sccm', limit=5)).count('box') == 3
    partial = knowledge.search('sccm orchard variant', limit=5)
    assert sum(hit.partial_match for hit in partial.results) == 2
    assert 'Only public references' in partial.notice
