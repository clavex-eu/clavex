#!/usr/bin/env python3
"""Produce a review queue from the unchanged R1.1 canonical gap inventory.
This tool writes no OpenAPI operations and cannot turn incomplete coverage green.
"""
import argparse
import collections
import hashlib
import json
import re
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output', type=Path, required=True)
parser.add_argument('--check', action='store_true', help='Return failure while any baseline gap remains.')
args = parser.parse_args()
root = Path(__file__).resolve().parents[2]
evidence = root / 'docs/release/evidence/r1-1'
ledger_path = evidence / 'openapi-discrepancy-ledger.json'
ledger = json.loads(ledger_path.read_text())
manifest = json.loads((evidence / 'manifest.json').read_text())
assert hashlib.sha256(ledger_path.read_bytes()).hexdigest() == manifest['files'][str(ledger_path.relative_to(root))]['sha256']
gaps = ledger['final_missing']
assert len(gaps) == 641 and len({(x['method'], x['path']) for x in gaps}) == 641
runtime = json.loads((evidence / 'echo-runtime-routes-configured.json').read_text())
canonical = lambda path: re.sub(r':([A-Za-z_][A-Za-z0-9_]*)', r'{\1}', path)
handlers = {(x['method'], canonical(x['path'])): x['name'] for x in runtime}
aliases = {(x['method'], canonical(y['path'])) for x in ledger['parameter_alias_groups'] for y in x['registrations']}
sources = [(p, p.read_text()) for p in (root / 'internal/handler').glob('*.go') if not p.name.endswith('_test.go')]
queue = []
for gap in gaps:
    key = gap['method'], gap['path']
    full = handlers[key]
    match = re.search(r'\(\*([^)]*)\)\.([^-]+)', full)
    receiver, method = match.groups() if match else ('', '')
    source_files = [str(p.relative_to(root)) for p, source in sources if method and re.search(r'func\s+\([^)]*\*' + re.escape(receiver) + r'\)\s+' + re.escape(method) + r'\s*\(', source)]
    text = (gap['path'] + ' ' + gap['handler']).lower()
    if key in aliases:
        priority, owner, obligation = 'P0', 'Management authorization maintainers', 'Resolve effective Echo precedence and both wrapper/group permission chains before describing either alias.'
    elif any(x in text for x in ['oidch.', '/token', '/register', '/.well-known/openid', '/.well-known/oauth']):
        priority, owner, obligation = 'P0', 'OAuth/OIDC and SPIFFE maintainers', 'Map exact DCR/SPIFFE metadata, discovery, client authentication, allowed grants/scopes and tenant/policy admission separately.'
    elif any(x in text for x in ['federat', 'cross-org', 'trust', 'jwt-bearer', 'exchange']):
        priority, owner, obligation = 'P0', 'Federation and trust maintainers', 'Review issuer/client/tenant binding and authorization separately from credential verification.'
    elif gap['method'] in ['POST', 'PUT', 'PATCH', 'DELETE']:
        priority, owner, obligation = 'P1', 'Management authorization maintainers', 'Review permission changes, owner scope, CSRF where applicable, transaction effects and denial behavior.'
    elif any(x in text for x in ['wallet', 'oid4', '/vct', 'credential', 'verif']):
        priority, owner, obligation = 'P2', 'Credential and wallet maintainers', 'Review protocol profile, credential disclosure/issuance and resource authorization.'
    else:
        priority, owner, obligation = 'P2', 'Public API domain maintainers', 'Assign a named reviewer for this concrete handler and its route-group authentication/permissions.'
    queue.append({**gap, 'priority': priority, 'owner_role': owner, 'runtime_handler': full, 'source_files': source_files,
                  'required_source_contract': [obligation, 'Read server.go route group/middleware and concrete handler; parameter aliases are not permission equivalence.', 'Pin request DTO/validation, response/status/error paths, exact auth/permission and durable effects.', 'Add a concrete operationId and independently verify actual request/denial cases; no placeholder or generic action wildcard.'],
                  'state': 'OPEN', 'owner_assignment': 'Maintainer must assign a named domain owner; role is a proposed routing queue.'})
queue.sort(key=lambda x: (x['priority'], x['owner_role'], x['path'], x['method']))
output = {'status': 'BLOCKED', 'baseline': '913422cc40650cbfa64d5e1e10a904c8457557e8',
          'frozen_inventory_sha256': hashlib.sha256(ledger_path.read_bytes()).hexdigest(),
          'canonical_uncovered': 641, 'original_R1_discrepancies': 646,
          'priority_counts': dict(collections.Counter(x['priority'] for x in queue)),
          'owner_counts': dict(collections.Counter(x['owner_role'] for x in queue)), 'operations': queue}
args.output.write_text(json.dumps(output, indent=2) + '\n')
print(json.dumps({k: v for k, v in output.items() if k != 'operations'}))
if args.check:
    raise SystemExit(1)
