import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import ts from 'typescript'
const source = readFileSync(new URL('../src/lib/runtimeConfig.ts', import.meta.url), 'utf8')
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } }).outputText
const { apiOrigin } = await import('data:text/javascript;base64,' + Buffer.from(js).toString('base64'))
globalThis.window = { location: { protocol: 'https:' } }
assert.equal(apiOrigin(), '')
for (const value of ['https://api.example.test', 'https://api.example.test:8443/']) {
  window.__CLAVEX_RUNTIME_CONFIG__ = { apiOrigin: value }
  assert.equal(apiOrigin(), new URL(value).origin)
}
for (const value of ['javascript:alert(1)', '//remote.test', 'https://user:pass@remote.test', 'https://remote.test/path', 'https://remote.test?token=x', 'https://remote.test/#x', 'http://remote.test']) {
  window.__CLAVEX_RUNTIME_CONFIG__ = { apiOrigin: value }
  assert.throws(apiOrigin, undefined, value)
}
window.location.protocol = 'http:'
window.__CLAVEX_RUNTIME_CONFIG__ = { apiOrigin: 'http://localhost:9000' }
assert.equal(apiOrigin(), 'http://localhost:9000')
console.log('runtime API origins: same-origin default, explicit origin and boundary denials PASS')
