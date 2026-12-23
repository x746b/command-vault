# PayloadsAllTheThings import

Source: <https://github.com/swisskyrepo/PayloadsAllTheThings> (MIT, Copyright (c) 2019 Swissky and
contributors). The pinned revision is recorded in `SOURCES.lock.json`.

## Contract

- One bundle per topic Markdown file, domain `web`, document kind `payload-reference`.
- Section headings carry the full topic path plus common acronyms (SSTI, SSRF, XXE, JWT, ...).
- Payloads are searchable text only. No commands or scripts are extracted, and nothing is executed.
- Dropped: summaries, references, labs, tool sections without a code block, the
  `Methodology and Resources` link stubs, and directories starting with `_` or `.`.
- Attached files (wordlists, sample uploads, images) are not imported.
- Normal secret redaction applies during indexing.

## Search behaviour

Default knowledge search shows at most two payload references in each window of five results while
other matches remain. Excess references are deferred, not dropped. Filters such as
`source_name=payloadsallthethings` disable the sharing.

When only payload references match every term, up to three personal writeups matching some terms are
added with `partial_match=true`, and references may take three of each five results. Required terms
still apply to them. Use a `writeup_type` filter to see more than three.

## Build a candidate

```bash
git clone https://github.com/swisskyrepo/PayloadsAllTheThings <checkout>
python scripts/build_payloads_bundles.py --repository <checkout> \
  --revision "$(git -C <checkout> rev-parse HEAD)" --output <new-directory>/bundles
python scripts/build_research_candidate.py --baseline ~/.local/share/command-vault/vault.db \
  --candidate <new-directory>/vault.db --bundles <new-directory>/bundles
```

To refresh a vault that already contains an older revision, add
`--replace-source payloadsallthethings`. This changes only the new candidate, and replaced
documents receive new IDs. Promotion remains a separate, approved step: see [`MIGRATION.md`](MIGRATION.md).
