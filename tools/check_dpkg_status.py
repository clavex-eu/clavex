#!/usr/bin/env python3
"""Reject incomplete Debian status records before accepting an image SBOM."""
import argparse
from email.parser import Parser
import json
from pathlib import Path


def inspect(directory):
    packages = {}
    for path in sorted(directory.iterdir()):
        if not path.is_file() or path.name.endswith('.md5sums'):
            continue
        record = Parser().parsestr(path.read_text())
        if record.defects or not all(record.get(k) for k in ('Package', 'Version', 'Status')):
            raise ValueError(f'malformed package status: {path.name}')
        packages[record['Package']] = record['Version']
    for required in ('ca-certificates', 'tzdata'):
        if required not in packages:
            raise ValueError(f'missing package status: {required}')
    return packages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    print(json.dumps({'status': 'PASS', 'packages': inspect(args.directory)}, sort_keys=True))


if __name__ == '__main__':
    main()
