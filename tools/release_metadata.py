#!/usr/bin/env python3
"""Read versioned build requirements from the selected distribution, never publish."""
import argparse
import json
from pathlib import Path
import re
import subprocess


def requirements(root):
    match = re.search(r'^go (\d+\.\d+\.\d+)\s*$', (root / 'go.mod').read_text(), re.M)
    if not match:
        raise ValueError('go.mod must pin a complete Go patch version')
    versions = [int(p.name.split('_', 1)[0]) for p in (root / 'internal/db/migrations').glob('*.up.sql')]
    if not versions:
        raise ValueError('no versioned migrations')
    return {'go': 'go' + match[1], 'schema': max(versions)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', required=True)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    actual = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
    if actual != args.revision:
        parser.error('source revision does not match HEAD')
    data = {'version': args.version, 'commit': actual, **requirements(root)}
    args.output.write_text(json.dumps(data, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
