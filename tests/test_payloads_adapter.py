"""PayloadsAllTheThings adapter, build wrapper, replacement, and result sharing."""

import importlib.util
import json
from pathlib import Path
import subprocess

import pytest

from command_vault.adapters.markdown_reference import parse_sections
from command_vault.adapters.payloads import PayloadsAllTheThingsAdapter
from command_vault.database import Database
from command_vault.documents import knowledge_chunks
from command_vault.knowledge import Knowledge, share_reference_results
from command_vault.research import load_research_bundle
from command_vault.research_indexer import ResearchIndexer


ROOT = Path(__file__).resolve().parents[1]
REVISION = '1' * 40
README = '''# Server Side Template Injection

> Orchard templates evaluate input.

## Summary

* [Tools](#tools)

## Tools

* [example/tool](https://example.org) - An orchard link list that is only links

### Scanner

```bash
# not a heading
scanner --orchard target
```

## Methodology

### Detect

```
{{7*7}}
```

## References

- [Orchard post](https://example.org/post)

### Nested reference

Dropped with its parent section, orchard included.
'''


def _script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def repository(tmp_path):
    root = tmp_path / 'repository'
    files = {
        'README.md': '# Root\n\nNot a topic document.',
        'Server Side Template Injection/README.md': README,
        'Server Side Template Injection/Python.md': '# SSTI - Python\n\n## Jinja2\n\nOrchard payload text for the template engine.\n',
        'Methodology and Resources/Moved.md': '# Moved\n\nContent of this page has been moved elsewhere.',
        '_template_vuln/README.md': '# Template\n\nRepository furniture, not a vulnerability.',
        'Zip Slip/README.md': '# Zip Slip\n\n## References\n\n- Only references remain in this file.\n',
    }
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    (root / 'Zip Slip' / 'link.md').symlink_to(root / 'README.md')
    return root


def _build(repository, output, revision=REVISION):
    return PayloadsAllTheThingsAdapter(repository, revision).build(output)


def test_build_selects_topics_and_normalizes_sections(repository, tmp_path):
    report = _build(repository, tmp_path / 'bundles')
    assert [path.name for path in report.bundles] == [
        'server-side-template-injection-python', 'server-side-template-injection']
    assert (report.topics, report.empty_files) == (1, 1)
    loaded = load_research_bundle(report.bundles[1])
    manifest, document = loaded.manifest, loaded.document
    assert manifest.document_kind == 'payload-reference' and manifest.domain == 'web'
    assert manifest.source.license_expression == 'MIT' and manifest.source.revision == REVISION
    assert str(manifest.source.upstream_url).endswith(
        f'/blob/{REVISION}/Server%20Side%20Template%20Injection/README.md')
    root = 'Server Side Template Injection (SSTI)'
    chunks = {chunk['section']: chunk['content'] for chunk in knowledge_chunks(document)}
    assert set(chunks) == {root, f'{root} > Tools > Scanner', f'{root} > Methodology > Detect'}
    assert '# not a heading' in chunks[f'{root} > Tools > Scanner']
    # A short payload survives the chunker's minimum length unchanged.
    assert '{{7*7}}' in chunks[f'{root} > Methodology > Detect']
    assert report.padded_sections == 1
    assert 'example/tool' not in document and 'Nested reference' not in document


def test_build_is_deterministic_and_refuses_replacement(repository, tmp_path):
    first, second = _build(repository, tmp_path / 'one'), _build(repository, tmp_path / 'two')
    for left, right in zip(first.bundles, second.bundles, strict=True):
        for name in ('manifest.json', 'document.md'):
            assert (left / name).read_bytes() == (right / name).read_bytes()
    with pytest.raises(ValueError, match='already exists'):
        _build(repository, tmp_path / 'one')


@pytest.mark.parametrize('revision', ['main', 'A' * 40, '1' * 39, None])
def test_revision_must_be_pinned(repository, revision):
    with pytest.raises(ValueError, match='Revision'):
        PayloadsAllTheThingsAdapter(repository, revision)


def test_unterminated_fence_and_name_collision_are_rejected(repository, tmp_path):
    with pytest.raises(ValueError, match='unterminated'):
        parse_sections('# One\n\n```\nopen')
    (repository / 'Zip Slip' / 'A b.md').write_text('# A\n\nOrchard document text long enough.')
    (repository / 'Zip Slip' / 'A-b.md').write_text('# A\n\nOrchard document text long enough.')
    with pytest.raises(ValueError, match='collide'):
        _build(repository, tmp_path / 'bundles')
    assert not (tmp_path / 'bundles').exists()


def test_wrapper_requires_matching_clean_checkout(repository, tmp_path, capsys):
    def git(*arguments):
        return subprocess.run(['git', '-C', str(repository), '-c', 'user.name=t', '-c', 'user.email=t@example.org',
                               *arguments], check=True, capture_output=True, text=True).stdout.strip()
    git('init', '-q')
    git('add', '-A')
    git('commit', '-qm', 'fixture')
    head = git('rev-parse', 'HEAD')
    builder = _script('build_payloads_bundles')
    with pytest.raises(ValueError, match='HEAD'):
        builder.build_bundles(repository, REVISION, tmp_path / 'bundles')
    builder.main(['--repository', str(repository), '--revision', head, '--output', str(tmp_path / 'bundles')])
    output = capsys.readouterr().out
    assert json.loads(output)['bundle_count'] == 2 and str(repository) not in output
    (repository / 'README.md').write_text('changed')
    with pytest.raises(ValueError, match='local changes'):
        builder.build_bundles(repository, head, tmp_path / 'other')


@pytest.fixture
def corpus(repository, tmp_path):
    db = Database(str(tmp_path / 'vault.db'))
    with db.transaction(), db._get_connection() as conn:
        for number in range(1, 4):
            conn.execute('INSERT INTO writeups (id,filename,filepath,writeup_type) VALUES (?,?,?,?)',
                         (number, f'box{number}.md', f'/box{number}.md', 'box'))
            conn.execute('INSERT INTO writeup_chunks (writeup_id,section,content,chunk_index) VALUES (?,?,?,?)',
                         (number, 'Notes', f'orchard note {number} ' + 'filler words ' * 60, 0))
    for number in range(6):
        (repository / 'Zip Slip' / f'Extra{number}.md').write_text(f'# X\n\norchard orchard payload variant {number}\n')
    _build(repository, tmp_path / 'bundles')
    ResearchIndexer(db).index_directory(tmp_path / 'bundles')
    return db


def _files(page):
    return [hit.source['filename'] if isinstance(hit.source, dict) else hit.source.filename for hit in page.results]


def test_default_search_shares_results_and_explicit_source_does_not(corpus):
    knowledge = Knowledge(corpus)
    default = _files(knowledge.search('orchard', limit=5))
    assert sum(name.startswith('box') for name in default) == 3
    explicit = _files(knowledge.search('orchard', limit=5, source_name='payloadsallthethings'))
    assert len(explicit) == 5 and all(name.startswith('payloads') for name in explicit)


def test_shared_order_is_complete_and_stable_across_cursors(corpus):
    knowledge = Knowledge(corpus)
    whole = [hit.id for hit in knowledge.search('orchard', limit=100, max_chars=20000).results]
    paged, cursor = [], None
    while True:
        page = knowledge.search('orchard', limit=2, cursor=cursor)
        paged.extend(hit.id for hit in page.results)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert paged == whole and len(whole) == len(set(whole)) > 5


def test_payloads_add_no_commands_or_scripts(corpus):
    with corpus._get_connection() as conn:
        assert conn.execute('SELECT COUNT(*) FROM commands').fetchone()[0] == 0
        assert conn.execute('SELECT COUNT(*) FROM scripts').fetchone()[0] == 0


def test_share_reference_results_defers_without_dropping():
    rows = ['r1', 'r2', 'r3', 'r4', 'p1', 'r5', 'p2', 'p3', 'p4']
    ordered = list(share_reference_results(rows, lambda row: row[0] == 'r'))
    assert ordered == ['r1', 'r2', 'p1', 'p2', 'p3', 'r3', 'r4', 'p4', 'r5']
    assert list(share_reference_results(['r1', 'r2', 'r3'], lambda row: True)) == ['r1', 'r2', 'r3']
    assert list(share_reference_results([], lambda row: True)) == []


def test_candidate_can_replace_a_pinned_revision(repository, tmp_path, corpus):
    builder = _script('build_research_candidate')
    _build(repository, tmp_path / 'next', '2' * 40)
    with pytest.raises(ValueError, match='revision conflicts'):
        builder.build_candidate(corpus.db_path, tmp_path / 'conflict.db', tmp_path / 'next')
    report = builder.build_candidate(corpus.db_path, tmp_path / 'replaced.db', tmp_path / 'next',
                                     replace_sources=['payloadsallthethings'])
    assert report['replaced_documents'] == {'payloadsallthethings': 8}
    candidate = Database(str(tmp_path / 'replaced.db'), readonly=True)
    with candidate._get_connection() as conn:
        assert [tuple(row) for row in conn.execute('SELECT name,revision FROM source_collections')] == [
            ('payloadsallthethings', '2' * 40)]
        assert conn.execute("SELECT COUNT(*) FROM writeups WHERE writeup_type='box'").fetchone()[0] == 3
    with pytest.raises(ValueError, match='not found'):
        builder.build_candidate(corpus.db_path, tmp_path / 'missing.db', tmp_path / 'next', replace_sources=['absent'])


def test_partial_writeups_are_flagged_when_only_references_match_fully(corpus):
    knowledge = Knowledge(corpus)
    page = knowledge.search('orchard variant', limit=5)
    assert page.match_mode == 'all_terms' and 'partial_match=true' in page.notice
    flags = [(hit.source.writeup_type, hit.partial_match) for hit in page.results]
    assert flags == [('research', False)] * 3 + [('box', True)] * 2
    whole = knowledge.search('orchard variant', limit=100, max_chars=20000)
    assert sum(hit.partial_match for hit in whole.results) == 3
    following = knowledge.search('orchard variant', limit=5, cursor=page.next_cursor)
    assert [hit.id for hit in [*page.results, *following.results]] == [hit.id for hit in whole.results][:10]


@pytest.mark.parametrize('query, options', [
    ('orchard', {}),                                                  # writeups match fully
    ('orchard note', {}),                                             # only writeups match fully
    ('orchard variant', {'source_name': 'payloadsallthethings'}),     # explicit scope
    ('orchard variant', {'writeup_type': 'box'}),                     # ordinary any-term fallback
    ('orchard variant', {'required_terms': ['variant']}),             # writeups lack a required term
])
def test_partial_writeups_are_not_added_otherwise(corpus, query, options):
    page = Knowledge(corpus).search(query, limit=100, max_chars=20000, **options)
    assert page.results and not any(hit.partial_match for hit in page.results)
    assert 'partial_match' not in page.notice
