# Clavex administration design system

Console scope: React/TypeScript, Tailwind and the existing Headless UI. Marketing has a separate navy/teal/amber composition. Do not copy its page palette into administration.

## Tokens

`frontend/src/index.css` defines the existing brand and semantic roles. `components/ui/palette.css` contains the shared status palette, using existing Clavex colours. Mint is the application canvas; white is the normal panel, input and dialog surface. The dark sidebar and logo remain recognizable.

| Role | Token |
|---|---|
| Canvas / panel / input | `--ui-canvas`, `--ui-surface`, `--ui-input` |
| Ink / description / placeholder | `--ui-text`, `--ui-muted`, `--ui-placeholder` |
| Borders / input boundary | `--ui-border`, `--ui-input-border` |
| Primary / hover / focus | `--ui-action`, `--ui-action-hover`, `--ui-focus` |
| Destructive / hover | `--ui-danger`, `--ui-danger-hover` |
| Navigation | `--ui-nav`, `--ui-nav-text`, `--ui-nav-muted` |
| Status | `--ui-{success,warning,danger,info,accent}-{text,surface}` |
| Overlay / shadow | `--ui-overlay`, `--ui-shadow` |
| Spacing | `--ui-space-{1,2,3,4,6,8}` |
| Content width | `--ui-content-width` (72rem) |

Use the existing Plus Jakarta Sans stack, 14px body, 13px descriptions, 20px page titles; existing radius scale 6/8/12/16px. Icons normally 16–20px, decorative status illustrations 32–40px. Keep responsive breakpoints at the existing Tailwind sm/md/lg values (640/768/1024px); content must shrink with min-width:0. Tables, code and large operational visualizations may scroll in a labelled region.

Primary uses existing brand 700 (`#0F6E56`) with white text, rather than the lighter accent green. Use contextual tints for status, selected navigation or explanatory alerts; do not tint entire configuration pages. Never convey status by colour alone.

## Shared components

Import `@/components/ui`. Button variants: primary, secondary, danger, ghost; unstyled is reserved for navigation, resource selection, tabs and icon controls whose geometry is part of their pattern. Do not override action colour or border inline. Native button type semantics are preserved; explicitly use type=button for cancel actions inside forms and type=submit for submissions.

Input, Textarea and Select support explicit labels, hints, errors, IDs, aria-describedby and aria-invalid. Checkbox/Radio/Switch retain native event semantics and keyboard behavior. FileUpload and SearchField reuse Input. Never use a placeholder as the only description of a security-sensitive field. Preserve native constraint validation and disabled/readOnly behavior.

Modal uses the existing Headless UI Dialog: portal, inert background, focus containment, Escape, accessible heading and return focus. ConfirmationDialog and ConfirmationHost replace browser confirms, preserving exact decision text and awaiting consent before mutation. Concurrent confirmations fail closed. Do not turn these controls into authorization bypasses.

Card, ConfigurationSection, PageHeader, EmptyState, Spinner/LoadingState, ErrorState, Badge/StatusIndicator, AlertBanner, TableContainer, CodeContainer and Pagination cover ordinary compositions. Existing React Query toasts remain; AdminPageFrame adds persistent feedback for failed active queries. Data loading or permission failures must not be reported as a verified empty dataset.

Headless UI TabGroup/TabList/Tab/TabPanels/TabPanel and Menu exports reuse the existing framework. Controlled legacy tabs use TabBar with arrow/Home/End navigation; retain their original page state. Existing search, filters, lists, tooltips and one-time credential reveal/copy flows remain supported. Native title tooltips are acceptable for supplementary information only; icon controls need accessible names.

## Patterns and approved exceptions

- Resource management: PageHeader, one primary page action, Card/list/table. Simple create/edit in Modal. OIDC Clients remains the reference.
- Master/detail: an explicit resource list and flexible white detail Card, with a centered EmptyState when no selection exists. Stack on mobile.
- Empty dataset: explanation and next step; do not duplicate the header creation action. Filtered results, failures, permissions and unavailable licensed features are distinct states.
- Configuration: white sections, labels/hints, inherited versus overridden settings, existing save/cancel and revision conflict behavior. Preserve backend validation and configuration authority.
- Operational: dashboards, charts, simulation traces, audit timelines and bulk tools retain their appropriate layouts, with shared typography, surfaces, controls and status tokens.
- Complex exceptions: onboarding remains a wizard; login flows/actions retain editors; JSON/DCQL/policy editing retains explicit code fields; credential import and key/CA rotation retain staged security confirmations; LDAP multi-step options remain in their existing modal. These are not reduced to a one-field dialog.

Never capture actual secrets, tokens, private keys or real identity attributes in examples/screenshots. One-time secret display remains controlled by existing pages; its reveal/copy/dismiss semantics must not be weakened or persisted by the design system.

## Development and verification

Run `npm run typecheck`, `npm run build`, `npm run ui:contracts`, and the design-system guard. The contract check compares routes/guards, API methods/arguments and authentication infrastructure with the reviewed downstream presentation-port checkpoint; it is source evidence, not backend acceptance.

Local catalog: `npm run dev -- --host 127.0.0.1`, open `/ui-catalog.html`. It is not a production administration route or a new product capability. Use its dialog, errors, disabled fields, native choices and tabs when implementing new screens.

Browser fixtures live in `frontend/tests`. They intercept all API calls and use reserved synthetic IDs/domains. They test presentation and client interactions, never assert live authorization, licensing, crypto or provider conformance. Use immutable built previews for final evidence; hot reload can invalidate a dialog/focus test while sources change.

Target WCAG 2.2 AA: keyboard access, visible focus, labels/errors, focus trapping/restoration, readable contrast and reflow. Axe provides automated checks, not certification. Incomplete contrast results and manual/assistive-technology gaps must stay documented.

Repeated rows must use Input/Select/Textarea `label` and their per-instance `useId`; do not assign the same literal ID inside a map. Labels accept React nodes to retain required markers, badges and contextual hints. Use explicit stable IDs only where a documented external selector requires them. The dark navigation uses a mint focus ring with sufficient contrast against its navy surface.

All legacy modal overlays now use DialogSurface; Modal composes its standard header/body on this same primitive. Drawers use the right-placement variant. The existing Wallet issuer-certificate dialog retains its Headless UI guard against closing during deletion; this is a documented behavioral exception, not a separate framework.

## API-key permission presentation

The existing mounted `/organizations/:org_id/api-keys` contract uses the security permission bucket. The console reads the existing effective-permission endpoint and enables creation/revocation only after a successful response containing `security:write`. Read-only, loading and failed permission resolution keep these actions disabled. Superadmin and legacy administrator permissions are expanded by the existing server service; no browser role bypass is introduced. Backend authorization and permission-grant restrictions remain authoritative.

## Human-review refinements

Use ResourceIdentity for names with managed ownership. Put metadata below the name, never compete for the same narrow line. ManagedBadge uses a concise nonbreaking label and retains full ownership/reference and reconciliation guidance in its title and accessible text. Users currently has no managed indicator contract; do not fabricate one.

Use FilterBar with labelled shared fields; keep labels intact and let controls wrap by their minimum usable width. PageHeader lets descriptions wrap while desktop actions keep their intrinsic width; narrow action groups may move below the heading. AlertBanner owns warning/info/danger/success colours, icon placement and title emphasis. Never use a `*-text` semantic token as an alert surface.

Workflow actions are primary, supporting row operations secondary, deletion/abort danger. Service-account rotation is intentionally secondary beside danger Delete; staged key rotation remains primary with existing explicit confirmations. Do not remove confirmations to restyle a button.

The console currently uses English page-local strings and browser-local number/date formatting, with no common locale selector or translation catalog. Custom Domains follow that existing convention. This is not a full internationalization implementation; unrelated legacy strings remain outside this correction.

## Regression guard and review

`npm run ui:check` rejects newly introduced raw form/button primitives, browser confirmations and inline hardcoded presentation colours outside the shared library and the approved logo implementation. The read-only `console-design-system` CI job runs this check on frontend changes. This is a practical source guard, not a proof of visual consistency. Review screenshots, keyboard behavior and semantic colour usage alongside it. The fixture preview and catalog are local developer tools, not new production routes.

## Responsive heading and action contract

Use PageHeader for page titles and SectionHeader for card/detail headings; both share the same HeaderLayout and ActionGroup. Put descriptions in the heading column and action buttons in the wrapping group. Do not recreate a nonwrapping `flex items-center justify-between` row for a long title plus actions. Use the same rule for nested resource panels.

Standard buttons protect minimum word width, disable character breaking and retain icon size. Wrap between actions first; longer labels may wrap only at normal word boundaries within a usable button. Do not infer readability from document overflow alone. Actual-view regression checks must inspect text line/word geometry and action-group reflow at narrow widths. The SCIM, populated Groups detail, Custom Domains cases in `responsive_action_closure.py` are the reference.

## Mandatory frontend quality gate

All frontend changes must preserve zero ESLint errors and zero warnings (`npm run lint`, including `--max-warnings 0`), successful `npm run typecheck`, `npm test`, `npm run build`, `npm run ui:check`, and applicable browser/accessibility regression tests. Do not weaken rules, add unjustified suppressions, hide files, or replace meaningful types with `any`. React effects must declare their dependencies and clean up requests, sockets and object URLs. Tests using synthetic API fixtures establish frontend behavior only; backend acceptance requires the actual isolated runtime. The existing CI console gate blocks frontend packaging on lint, type, unit, build and design-system failures.
