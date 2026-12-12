#!/usr/bin/env python3
"""Read-only lineage/catalog guard; never executes SQL or rewrites history."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from migration_catalog import check as check_catalog

ROOT = Path(__file__).resolve().parents[1]
PLAN_PATHS = ('private/migrations/plan.json', 'internal/db/public-plan.json')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validate(root, base=None, *, catalog=True):
    if base:
        base = subprocess.check_output(['git', '-C', str(root), 'rev-parse', '--verify', '--end-of-options', base + '^{commit}'], text=True).strip()
    if catalog:
        check_catalog(root)
    plans = {}
    used_shared = set()
    used_private = set()
    for relative in PLAN_PATHS:
        file = root / relative
        if not file.exists():
            continue
        plan = json.loads(file.read_bytes())
        if plan['format'] != 1 or plan['baseline'] != 217:
            raise ValueError('unsupported lineage format/baseline')
        lineage = plan['lineage']
        if lineage in plans or lineage not in ('private', 'public'):
            raise ValueError('duplicate/unknown lineage')
        history = file.parent / ('history' if lineage == 'private' else 'publichistory')
        actual = {p.name: digest(p.read_bytes()) for p in sorted(history.glob('*.sql'))}
        if actual != plan['history']:
            raise ValueError('historical SQL checksum mismatch')
        ids = set()
        reserved_dependencies = {}
        last = plan['baseline']
        for change in plan['changes']:
            logical = change['id']
            if logical in ids or change['version'] <= last:
                raise ValueError('duplicate or nonmonotonic mapping')
            if lineage == 'public' and logical.startswith('private/'):
                raise ValueError('reserved public change')
            if not set(change['requires']) <= ids:
                raise ValueError('missing/out-of-order prerequisite')
            if any(reserved_dependencies.get(dep, False) for dep in change['requires']) and change['source'] != 'reserved':
                raise ValueError('transitive reserved prerequisite')
            kind = change['source']
            valid = (kind == 'shared' and logical.startswith('shared/') and change['sql'].startswith('shared/')) or (kind == 'reserved' and lineage == 'private' and logical.startswith('private/') and change['sql'].startswith('reserved/')) or (kind == 'private-adapter' and lineage == 'private' and logical.startswith('adapter/') and change['sql'].startswith('private-adapters/')) or (kind == 'public-adapter' and lineage == 'public' and logical.startswith('adapter/') and change['sql'].startswith('public-adapters/'))
            if not valid:
                raise ValueError('invalid source classification/eligibility')
            private = kind in ('reserved', 'private-adapter')
            catalog = root / ('private/migrations/catalog' if private else 'internal/db/catalog')
            source = catalog / change['sql']
            (used_private if private else used_shared).add(source.resolve())
            if source.is_symlink() or not source.resolve().is_relative_to(catalog.resolve()):
                raise ValueError('catalog path escape')
            if digest(source.read_bytes()) != change['sha256']:
                raise ValueError('catalog payload checksum mismatch')
            if not change['preconditions'] or not change['postconditions']:
                raise ValueError('missing contract predicates')
            reserved_dependencies[logical] = kind == 'reserved' or any(reserved_dependencies.get(dep, False) for dep in change['requires'])
            ids.add(logical)
            last = change['version']
        if base:
            previous = subprocess.run(['git', '-C', str(root), 'show', f'{base}:{relative}'], capture_output=True, check=False)
            if previous.returncode == 0:
                old = json.loads(previous.stdout)
                if old['lineage'] != lineage or old['history'] != plan['history'] or old['baseline'] != plan['baseline']:
                    raise ValueError('historical lineage changed against base')
                if plan['changes'][:len(old['changes'])] != old['changes']:
                    raise ValueError('released migration mapping changed against base')
        plans[lineage] = plan
    if not plans:
        raise ValueError('no lineage plan')
    for directory, used in [('internal/db/catalog', used_shared), ('private/migrations/catalog', used_private)]:
        for source in (root / directory).rglob('*.sql'):
            if source.is_symlink() or source.resolve() not in used:
                raise ValueError('unclassified/unmapped catalog SQL: ' + str(source.relative_to(root)))
    if len(plans) == 2:
        def shared(plan):
            return {c['id']: {k: v for k, v in c.items() if k != 'version'} for c in plan['changes'] if c['id'].startswith('shared/')}
        if shared(plans['private']) != shared(plans['public']):
            raise ValueError('shared schema change authored differently or missing in one distribution')
    return {k: {'baseline': p['baseline'], 'historical_pairs': len(p['history']) // 2, 'future_changes': len(p['changes'])} for k, p in plans.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--base', help='reviewed prior commit for append-only comparison')
    args = parser.parse_args()
    print(json.dumps(validate(args.root, args.base), sort_keys=True))


if __name__ == '__main__':
    main()
