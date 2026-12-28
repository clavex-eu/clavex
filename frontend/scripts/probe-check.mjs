// Offline observations only. Never read credentials, URLs or environment settings.
const values = new Map()
const fields = ['startup', 'health', 'ready', 'admission']
for (const arg of process.argv.slice(2)) {
  const match = /^(startup|health|ready|admission)=(ok|failed|unknown)$/.exec(arg)
  if (!match || values.has(match[1])) {
    console.error('Use each field once. Supply only ok, failed or unknown.')
    process.exit(2)
  }
  values.set(match[1], match[2])
}
const advice = {
  startup: 'Check the startup probe, initialization and the migration ledger.',
  health: 'Check process responsiveness at /healthz and the local probe path.',
  ready: 'Keep traffic off this replica. Check /readyz, SQL and Redis. Readiness alone is not a restart signal.',
  admission: 'Verify schema, migration ownership, custody and current revocations before resuming consumers.',
}
for (const key of fields) {
  const status = values.get(key) ?? 'unknown'
  if (status !== 'ok') {
    const context = !values.has(key) ? '(not supplied)' : status === 'unknown' ? '(unverified)' : '(reported failure)'
    console.log(key, status, context, advice[key])
    process.exitCode = 1
  }
}
if (!process.exitCode) console.log('Declared checks passed. This does not authorize reopening the service.')
