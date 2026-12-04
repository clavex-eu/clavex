# Console regression tests

Run `npm run lint`, `npm run typecheck`, `npm test`, `npm run ui:check` and `npm run build`. Browser fixtures use Playwright for isolated synthetic UI states; they are not backend acceptance. Set CHROMIUM_EXECUTABLE and AXE_CORE_PATH to installed tools, and pass persistent output directories to scripts. `responsive_action_closure.py` checks the public Groups, populated SCIM warning and Custom Domains pages at 320/390/768/1440, plus representative shared headers. Private SaaS billing has no public route and is not simulated.

Use actual isolated backend/dependencies for permission, issuance and configuration acceptance; never point mutation tests at a real installation. Keep screenshots/tokens/secrets out of Git. Dispose of task-owned lab resources after preserving receipts.
