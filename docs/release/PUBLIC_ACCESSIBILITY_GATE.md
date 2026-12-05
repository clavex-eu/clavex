# Public distribution accessibility acceptance

A public source repository does not establish that its container images are public. Every release must verify anonymous image pulls, exact immutable digests, anonymous installer URLs and a disposable external-user installation before claiming public availability.

Use a clean client without cached registry credentials (for example Skopeo with explicit `--no-creds` and an empty isolated auth configuration). Pull and verify complete images, including manifests, layers and attestations; successful manifest retrieval alone is not installation acceptance. Cover every documented Clavex component and supported image reference, including the operator. Record missing optional helpers explicitly.

Install the released Helm package in an isolated disposable Kubernetes environment with explicit kubeconfig, disposable data, no registry credentials and no imagePullSecrets. Verify workloads become Ready and complete application bootstrap/authentication. Do not modify an existing installation. Keep image-pull, workload-readiness and application-smoke results distinct.

Review package inventory and distribution boundaries before any irreversible public-visibility change. Historical manifests and attestations must belong to the approved public distribution. Package visibility and product edition licensing are separate concerns. Preserve existing license terms.

A release remains blocked when mandatory public-accessibility evidence is missing. Download counters are requests, not unique users or installations. No added telemetry is required.
