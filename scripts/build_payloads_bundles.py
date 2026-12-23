"""Build PayloadsAllTheThings bundles from a pinned, clean offline checkout."""

import argparse
import json
from pathlib import Path
import subprocess

from command_vault.adapters.payloads import PayloadsAllTheThingsAdapter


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


def build_bundles(repository: str | Path, revision: str, output: str | Path) -> dict:
    """Return JSON-safe aggregate counts without source content or paths."""
    verify_checkout(repository, revision)
    report = PayloadsAllTheThingsAdapter(repository, revision).build(output)
    return {
        'bundle_count': len(report.bundles), 'topics': report.topics, 'sections': report.sections,
        'dropped_sections': report.dropped_sections, 'padded_sections': report.padded_sections,
        'empty_files': report.empty_files,
    }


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
