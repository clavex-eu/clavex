// Collect notices from this exact npm lock/install, outside the public web root.
import { readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'))
let text = 'Clavex public frontend dependency notices\nConservative production dependency lock graph; build-only tooling is not distributed in the frontend runtime image.\nApplication terms: LICENSE and FEATURES.md.\n'
for (const [path, item] of Object.entries(lock.packages).sort(([a], [b]) => a.localeCompare(b))) {
  if (!path || !path.startsWith('node_modules/') || path.includes('..') || item.link) {
    if (path) throw new Error(`Unsupported package location: ${path}`)
    continue
  }
  if (item.dev) continue
  text += `\n=== ${path} ${item.version} (declared license: ${item.license ?? 'unspecified'}) ===\n`
  let files
  try { files = readdirSync(path, { withFileTypes: true }) } catch (error) {
    if (item.optional && error.code === 'ENOENT') { text += 'Optional platform package absent from this build.\n'; continue }
    throw error
  }
  let found = false
  for (const file of files.sort((a, b) => a.name.localeCompare(b.name))) {
    if (!/^(licen[sc]e|copying|notice)/i.test(file.name)) continue
    if (!file.isFile()) throw new Error(`Nonregular notice: ${path}/${file.name}`)
    text += `--- ${file.name} ---\n${readFileSync(join(path, file.name), 'utf8')}\n`
    found = true
  }
  if (!found) {
    for (const file of files) {
      if (!file.isFile() || !/^readme/i.test(file.name)) continue
      const readme = readFileSync(join(path, file.name), 'utf8')
      if (/permission is hereby granted/i.test(readme) && /copyright/i.test(readme)) {
        text += `--- ${file.name} (contains the upstream license text) ---\n${readme}\n`
        found = true
      }
    }
  }
  if (!found) throw new Error(`No distributed license text found for ${path}; review upstream terms before packaging`)
}
writeFileSync(process.argv[2] ?? 'THIRD_PARTY_NOTICES.frontend.txt', text)
