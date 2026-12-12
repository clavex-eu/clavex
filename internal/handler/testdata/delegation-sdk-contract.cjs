// App acceptance probe against an independently supplied, existing SDK build.
// This file contains no SDK implementation. Synthetic credentials arrive only
// through stdin and never appear in argv, files or diagnostic output.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
async function verify() {
  const sdk = process.env.TEST_DELEGATION_NODE_DIST
  assert.ok(sdk, 'a separately built SDK dist directory is required')
  const { ClavexClient } = require(path.resolve(sdk, 'index.js'))
  const config = JSON.parse(fs.readFileSync(0, 'utf8'))
  const source = new ClavexClient(config.base, { token: config.adminA })
  const target = new ClavexClient(config.base, { token: config.adminB })
  const trust = await source.crossOrgTrust.get(config.source, config.trust)
  assert.equal(trust.source_org_id, config.source)
  assert.equal(trust.target_org_id, config.target)
  assert.ok(trust.revision > 0)
  const binding = await source.delegation.get(config.source, config.binding)
  assert.equal(binding.spec.source_profile, 'public_dpop')
  assert.ok(binding.approved_a && binding.approved_b)
  const received = await target.delegation.list(config.target)
  assert.ok(received.some(item => item.id === config.binding))
  await assert.rejects(() => source.delegation.change(config.target, config.binding, binding.version, 'approve'))
  await assert.rejects(() => source.delegation.change(config.source, config.binding, binding.version + 1, 'approve'))
  const status = await source.delegation.status(config.source)
  assert.equal(status.configured_gate_valid, true)
}
verify().then(() => console.log('Node SDK real-handler contracts passed')).catch(() => {
  console.error('Node SDK real-handler contract failed')
  process.exitCode = 1
})
