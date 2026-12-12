# Administration frontend changes

Read `../docs/ui/DESIGN_SYSTEM.md` before changing console presentation. Reuse existing `components/ui` and semantic tokens in `src/index.css`. Preserve the logo, mint canvas and dark navigation. No new UI framework or independent page palette.

Use shared controls and dialogs for simple creation/editing. Keep complex security workflows explicit. Do not add raw button/input/select/textarea primitives outside the shared library without a documented exception. Do not add browser confirm calls. Never put secrets in catalog fixtures, screenshots, logs or persisted test state.

Keep API payloads, routes/deep links, authentication, permissions, tenant isolation, feature gates, licensing and custody unchanged during presentation work. Update route/state inventory and visual evidence when introducing views. Run focused interaction/accessibility checks and the design-system guard. A passing build is not visual acceptance.

## Mandatory frontend quality gate

All frontend changes must preserve zero ESLint errors and zero warnings (`npm run lint`, including `--max-warnings 0`), successful `npm run typecheck`, `npm test`, `npm run build`, `npm run ui:check`, and applicable browser/accessibility regression tests. Do not weaken rules, add unjustified suppressions, hide files, or replace meaningful types with `any`. React effects must declare their dependencies and clean up requests, sockets and object URLs. Tests using synthetic API fixtures establish frontend behavior only; backend acceptance requires the actual isolated runtime. The existing CI console gate blocks frontend packaging on lint, type, unit, build and design-system failures.

Canonical product development is private-first. Follow `../docs/architecture/CLAVEX_REPOSITORY_AND_DISTRIBUTION_GOVERNANCE.md`. The public console is selected by the accepted deterministic server exporter, with reviewed downstream diffs and independent destination evidence. Pre-foundation maintenance remains a private-first manual adaptation; satellite governance remains separate. Preserve accepted UX and do not infer edition or distribution scope from identical filenames.

Workspace policy: follow `../docs/development/CLAVEX_WORKSPACE_GOVERNANCE.md`. Prefer safe direct development on a dedicated branch; justified isolation uses persistent sibling worktrees. Keep source, screenshots, review archives and required test receipts off `/tmp` as their sole location. Preserve concurrent work and use incremental local checkpoints. Relocation/cleanup never authorizes branch switching, deletion or publication. Frontend zero-error/zero-warning and existing regression gates remain unchanged.
