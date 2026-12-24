"""Build Misconfiguration Manager (SCCM) bundles from a pinned, clean offline checkout."""

import argparse
import json
from pathlib import Path

from command_vault.adapters.markdown_reference import verify_checkout
from command_vault.adapters.misconfiguration_manager import MisconfigurationManagerAdapter


def build_bundles(repository: str | Path, revision: str, output: str | Path) -> dict:
    """Return JSON-safe aggregate counts without source content or paths."""
    verify_checkout(repository, revision)
    return MisconfigurationManagerAdapter(repository, revision).build(output).summary()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', type=Path, required=True)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    print(json.dumps(build_bundles(args.repository, args.revision, args.output), sort_keys=True,
                     indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
