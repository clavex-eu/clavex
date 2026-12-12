import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { check, contracts, authenticationFiles, sha256 } from './ui-contract-check.mjs'

test('portable guard rejects API, route and authentication deltas without private Git', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'clavex-ui-contract-'))
  try {
    for (const dir of ['src/distribution', 'src/lib', 'src/stores', 'tests']) fs.mkdirSync(path.join(root, dir), {recursive: true})
    fs.writeFileSync(path.join(root, 'src/distribution/profile.ts'), 'export const publicDistribution = true')
    const original = 'api.get("/groups"); const view = <RequireAuth><Route path="/groups" /></RequireAuth>'
    fs.writeFileSync(path.join(root, 'src/View.tsx'), original)
    const baseline = {profile: 'public', revision: 'synthetic', files: {'src/View.tsx': contracts('View.tsx', original)}, authentication: {}}
    for (const file of authenticationFiles) {
      fs.writeFileSync(path.join(root, file), 'export {}')
      baseline.authentication[file] = sha256('export {}')
    }
    fs.writeFileSync(path.join(root, 'tests/ui-contract-public.json'), JSON.stringify(baseline))
    assert.equal(check(root).status, 'PASS')
    fs.writeFileSync(path.join(root, 'src/View.tsx'), original.replace('/groups', '/users'))
    assert.throws(() => check(root), /API\/route\/guard delta/)
    fs.writeFileSync(path.join(root, 'src/View.tsx'), original.replace('path="/groups"', 'path="/users"'))
    assert.throws(() => check(root), /API\/route\/guard delta/)
    fs.writeFileSync(path.join(root, 'src/View.tsx'), original)
    fs.writeFileSync(path.join(root, authenticationFiles[0]), 'export const changed = true')
    assert.throws(() => check(root), /Authentication\/runtime/)
  } finally { fs.rmSync(root, {recursive: true, force: true}) }
})
