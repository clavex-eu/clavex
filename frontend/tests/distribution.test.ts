import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

test('reserved Cloud UI is physically separate and composed at build time', () => {
 const app=fs.readFileSync('src/App.tsx','utf8')
 const layout=fs.readFileSync('src/layouts/TenantLayout.tsx','utf8')
 const pub=fs.readFileSync('src/distribution/public.tsx','utf8')

 assert.ok(app.includes('{reservedTenantRoutes}'))
 assert.ok(layout.includes('...reservedTenantNavigation(base)'))
 assert.ok(!app.includes('pages/tenant/Billing'))
 assert.ok(!pub.includes('BillingPage'))
 assert.ok(pub.includes('reservedTenantRoutes = null'))
 const publicBuild=fs.readFileSync('src/distribution/profile.ts','utf8').includes('= true')
 if (publicBuild) {
  assert.ok(!fs.existsSync('src/distribution/private.tsx'))
  assert.ok(!fs.existsSync('private'))
  assert.ok(!fs.readFileSync('src/distribution/selected.tsx','utf8').includes('BillingPage'))
  return
 }
 const priv=fs.readFileSync('src/distribution/private.tsx','utf8')
 assert.ok(priv.includes('path="billing" element={<BillingPage />}'))
 assert.ok(priv.includes("from '../../private/Billing'"))
 assert.ok(priv.includes('`${base}/billing`'))
 assert.ok(fs.existsSync('private/Billing.tsx'))
})
