# Misconfiguration Manager (SCCM) import

Source: <https://github.com/subat0mik/Misconfiguration-Manager> (GPL-3.0). The pinned revision is
recorded in `SOURCES.lock.json`. The content is never stored in this repository.

## Contract

- One bundle per attack technique (COERCE, CRED, ELEVATE, EXEC, RECON, TAKEOVER) plus the technique
  index, domain `active-directory`, document kind `technique-reference`.
- Section headings carry the technique ID, its description, and the product names SCCM, MECM, ConfigMgr.
- Dropped: ATT&CK mappings, defensive IDs, references, and all defense and detection pages.
- Text only. No commands or scripts are extracted, and nothing is executed.

## Search behaviour

Default knowledge search includes these documents only when the query or a required term names the
product, one of its components, or a technique ID such as `CRED-1`. A general query such as
"NTLM relay" is unaffected. For SCCM queries, the sharing and `partial_match` rules in
[`PAYLOADS-IMPORT.md`](PAYLOADS-IMPORT.md) apply. `source_name=misconfiguration-manager` or
`writeup_type=research` always reaches them.

## Build a candidate

```bash
git clone https://github.com/subat0mik/Misconfiguration-Manager <checkout>
python scripts/build_sccm_bundles.py --repository <checkout> \
  --revision "$(git -C <checkout> rev-parse HEAD)" --output <new-directory>/bundles
python scripts/build_research_candidate.py --baseline ~/.local/share/command-vault/vault.db \
  --candidate <new-directory>/vault.db --bundles <new-directory>/bundles
```

To refresh an older import, add `--replace-source misconfiguration-manager`. Promotion remains a
separate, approved step: see [`MIGRATION.md`](MIGRATION.md).
