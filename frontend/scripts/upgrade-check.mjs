// Advisory only. Accept explicit, non-sensitive observations, never a DSN or an env file.
const keys = ['schema','dirty','writers','runtimeMigrates','restricted','snapshot']
const input = new Map()
for (const arg of process.argv.slice(2)) {
  const match = /^(\w+)=(\d+|yes|no)$/.exec(arg)
  if (!match || !keys.includes(match[1]) || input.has(match[1])) {
    console.error('Use unique documented fields only. Do not supply credentials.')
    process.exit(2)
  }
  input.set(match[1], match[2])
}
const checks = [
  ['snapshot','yes','Confirm a recoverable snapshot and separate key custody.'],
  ['writers','1','Schedule exactly one migration job for the database.'],
  ['runtimeMigrates','no','Check the effective runtime setting after rendering.'],
  ['restricted','yes','Confirm a separate restricted runtime identity.'],
  ['dirty','no','Stop replicas and reconcile unfinished migration state with the DBA.'],
  ['schema','231','Verify the supported lineage and schema 231 before opening traffic.']
]
for (const [field, expected, advice] of checks) {
  if (input.get(field) !== expected) {
    console.log(field, input.has(field) ? 'REVIEW' : 'UNKNOWN', advice)
    process.exitCode = 1
  }
}
if (!process.exitCode) console.log('Declared observations match the 231 checklist. Live admission is still required.')
