#!/usr/bin/env python3
"""Validate an assembled npm component against its explicitly approved license.

Private/public components may have independent license terms. The caller must
supply the authorized distribution's SPDX identifier and exact license text.
This check never rewrites package metadata or determines licensing policy.
"""
import argparse
import json
from pathlib import Path
import tarfile


def inspect(archive: Path, spdx: str, expected: bytes) -> dict:
    with tarfile.open(archive, 'r:gz') as package:
        metadata = package.extractfile('package/package.json')
        if metadata is None:
            raise ValueError('package metadata missing')
        doc = json.load(metadata)
        if doc.get('license') != spdx:
            raise ValueError('package SPDX differs from approved distribution')
        try:
            license_file = package.extractfile('package/LICENSE')
        except KeyError as exc:
            raise ValueError('approved license text missing from package') from exc
        if license_file is None or license_file.read() != expected:
            raise ValueError('package license text differs from approved text')
        return {'name': doc['name'], 'version': doc['version'], 'license': spdx, 'status': 'PASS'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--spdx', required=True)
    parser.add_argument('--license-text', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect(args.archive, args.spdx, args.license_text.read_bytes()), sort_keys=True))


if __name__ == '__main__':
    main()
