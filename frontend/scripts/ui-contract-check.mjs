/** Portable API/route/authentication preservation gate for both compositions. */
import ts from 'typescript'
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { pathToFileURL } from 'node:url'

export function contracts(file, source) {
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true,
    file.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
  const calls = [], routes = []
  function visit(node) {
    if (ts.isCallExpression(node) && /^api\.(?:get|post|put|patch|delete|request)$/.test(node.expression.getText(tree))) {
      calls.push(node.expression.getText(tree) + '(' + node.arguments.map(arg => arg.getText(tree)).join(',') + ')')
    }
    if ((ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) &&
        ['Route', 'RequireAuth', 'RequireSuperAdmin'].includes(node.tagName.getText(tree))) routes.push(node.getText(tree))
    ts.forEachChild(node, visit)
  }
  visit(tree)
  return { calls, routes }
}

export const authenticationFiles = ['src/lib/api.ts', 'src/lib/logout.ts', 'src/lib/runtimeConfig.ts', 'src/stores/auth.ts']
export const sha256 = value => crypto.createHash('sha256').update(value).digest('hex')

export function check(root = '.') {
  const publicBuild = /publicDistribution\s*=\s*true/.test(fs.readFileSync(path.join(root, 'src/distribution/profile.ts'), 'utf8'))
  const baselinePath = publicBuild ? 'tests/ui-contract-public.json' : 'private/ui-contract-baseline.json'
  const baseline = JSON.parse(fs.readFileSync(path.join(root, baselinePath), 'utf8'))
  if (baseline.profile !== (publicBuild ? 'public' : 'private')) throw new Error('contract baseline composition mismatch')
  if (process.env.UI_BASELINE && process.env.UI_BASELINE !== baseline.revision) throw new Error('UI_BASELINE does not match the reviewed portable snapshot')
  const actual = {}
  function walk(directory) {
    for (const entry of fs.readdirSync(path.join(root, directory), { withFileTypes: true })) {
      const file = path.posix.join(directory, entry.name)
      if (entry.isDirectory()) walk(file)
      else if (/\.tsx?$/.test(entry.name)) actual[file] = contracts(file, fs.readFileSync(path.join(root, file), 'utf8'))
    }
  }
  walk('src')
  if (!publicBuild) walk('private')
  for (const file of new Set([...Object.keys(baseline.files), ...Object.keys(actual)])) {
    const expected = baseline.files[file] ?? { calls: [], routes: [] }
    const current = actual[file] ?? { calls: [], routes: [] }
    if (JSON.stringify(expected) !== JSON.stringify(current)) throw new Error('API/route/guard delta requires review: ' + file)
  }
  for (const file of authenticationFiles) {
    if (sha256(fs.readFileSync(path.join(root, file))) !== baseline.authentication[file]) throw new Error('Authentication/runtime configuration changed: ' + file)
  }
  return { profile: baseline.profile, baseline: baseline.revision, files: Object.keys(actual).length,
    api_calls: Object.values(actual).reduce((n, value) => n + value.calls.length, 0),
    routes_guards: Object.values(actual).reduce((n, value) => n + value.routes.length, 0), status: 'PASS', source_only: true }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) console.log(JSON.stringify(check(), null, 2))
