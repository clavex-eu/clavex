#!/usr/bin/env python3
"""Generate immutable execution-plan content from one catalog and numeric maps."""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def generated(root):
    root = Path(root)
    entries = {}
    for name in ['internal/db/catalog/catalog.json', 'private/migrations/catalog/catalog.json']:
        path = root / name
        if not path.exists():
            continue
        catalog = json.loads(path.read_bytes())
        if catalog['format'] != 1:
            raise ValueError('unsupported canonical catalog')
        for entry in catalog['changes']:
            if 'version' in entry or entry['id'] in entries:
                raise ValueError('versioned/duplicate canonical change')
            private = name.startswith('private/')
            if (entry['source'] in ('reserved', 'private-adapter')) != private:
                raise ValueError('catalog contains wrong distribution source')
            entries[entry['id']] = entry
    plans = {}
    referenced = set()
    for name, mapping in [('private/migrations/plan.json', 'private/migrations/mapping.json'), ('internal/db/public-plan.json', 'internal/db/public-mapping.json')]:
        path = root / name
        if not path.exists():
            continue
        plan = json.loads(path.read_bytes())
        numbers = json.loads((root / mapping).read_bytes())
        if numbers['format'] != 1 or numbers['lineage'] != plan['lineage']:
            raise ValueError('mapping lineage mismatch')
        changes = []
        seen = set()
        for number in numbers['changes']:
            if set(number) != {'id', 'version'} or number['id'] in seen:
                raise ValueError('invalid/duplicate numeric mapping')
            seen.add(number['id'])
            entry = entries.get(number['id'])
            if entry is None:
                raise ValueError('mapped change missing from canonical catalog')
            eligible = ('shared', 'public-adapter') if plan['lineage'] == 'public' else ('shared', 'reserved', 'private-adapter')
            if entry['source'] not in eligible:
                raise ValueError('ineligible catalog source in distribution')
            changes.append(dict(entry, version=number['version']))
            referenced.add(number['id'])
        plan['changes'] = changes
        plans[name] = plan
    # Public trees intentionally omit the reserved catalog. Every distributable
    # catalog entry must still be mapped; private adapters are never exported.
    if set(entries) != referenced:
        raise ValueError('unmapped canonical change')
    return plans


def check(root=ROOT, write=False):
    root = Path(root)
    if not (root / 'internal/db/catalog/catalog.json').is_file():
        raise ValueError('missing shared canonical catalog')
    if (root / 'private/migrations/plan.json').exists() and not (root / 'private/migrations/catalog/catalog.json').is_file():
        raise ValueError('missing reserved canonical catalog')
    for name, plan in generated(root).items():
        path = Path(root) / name
        if write:
            path.write_text(json.dumps(plan, indent=2, sort_keys=True) + '\n')
        elif json.loads(path.read_bytes()) != plan:
            raise ValueError('execution plan differs from canonical catalog/mapping: ' + name)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--write', action='store_true', help='render plans; released prefix guard must subsequently pass')
    a = p.parse_args()
    check(write=a.write)
    print('PASS: single-authored catalog and independent numeric mappings')


if __name__ == '__main__':
    main()
