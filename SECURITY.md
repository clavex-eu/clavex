# Reporting security issues in Clavex

[Report a vulnerability privately on GitHub](https://github.com/clavex-eu/clavex/security/advisories/new) · [Published advisories](https://github.com/clavex-eu/clavex/security/advisories) · [Releases](https://github.com/clavex-eu/clavex/releases)

Use GitHub’s private reporting form, including for an official component without its own private intake. Name the affected repository and package. Components may have different maintainers and support schedules. **Do not post sensitive details in public issues, discussions or pull requests.** If the form is unavailable, you may ask for a private channel in a public issue without identifying the vulnerability, affected feature or customer.

## What to report

We welcome reports about released Clavex software, including official SDKs, integrations, containers, installation assets, Helm chart, operator, Terraform provider and the build and distribution chain. This includes the following areas.

- IAM, SSO, OAuth, OpenID, SAML, federation, digital credentials and wallet flows.
- Workload and machine identity, AuthZEN, delegated permissions, access reviews and administrative interfaces.
- Tenant and cross-organization boundaries, authentication pages, sessions, key custody, audit integrity and sensitive data handling.

Tell us if a scenario depends on a role, entitlement, experimental profile, integration or deployment setting. Privileged users can still cross important boundaries. We assess dependency and configuration reports for their impact on Clavex. For issues confined to another product, contact its maintainer privately.

Where available, include the component, version or commit, artifact digest, relevant configuration, required access, expected and observed behavior, impact and safe steps to reproduce. Mark static findings and runtime observations separately. A working exploit is not required. If the form asks for proof of concept, describe the evidence you have and what remains untested. Use synthetic examples and redact secrets, personal details and customer data. Do not send live credentials, keys, tokens or database dumps.

## Server maintenance

| Line | Maintenance |
|---|---|
| 3.2.x | Active. Recommended for new installations and upgrades. |
| 3.1.x | Active. Eligible for bug fixes and security updates. |
| 3.0.x | Security maintenance. Applicable security corrections are considered for backport. |
| Earlier lines | Transition to end of life under the rule below. |
| Development branches | Report issues privately. These branches are unsuitable for production deployment. |

Install the latest patch on your maintained line. See [server maintenance and upgrades](docs/release/maintenance.md) for the current choices. We assess backports by exposure, compatibility and whether a safe correction is feasible. Security support can mean a compatible correction, a supported mitigation or a documented and verified upgrade path. We do not promise a separate patch for every version or long-term support.

**Transition on publication of the original policy.** Every server release already published at that transition keeps its full six-month security window, through the end of the corresponding UTC date six calendar months after GitHub publication (the last day of the month if needed). Earlier lines retire release by release at that point. This does not shorten applicable contractual commitments. We continue handling reports received during support even after retirement. Development branches remain open for reports but are outside production support.

For future retirement of an active or security-maintained line, we will give at least **90 calendar days’ notice** in this policy and release notes, identifying the line, retirement date, replacement, upgrade prerequisites and handling of existing reports. This notice provision does not extend the earlier legacy windows. Separately versioned components follow independent maintenance schedules. Check their release notes and the [installation guide](https://docs.clavex.eu/quickstart/docker.html).

## What happens next

A maintainer acknowledges receipt, checks scope and urgency, and requests missing information. Initial triage is preliminary. Confirmation requires evidence of the behavior and its impact. We assess affected versions, review possible mitigations and prepare corrections privately in the canonical source before porting them to affected distributions. We check the affected behavior and relevant release lines before coordinating release, disclosure and closure.

| Milestone | Best-effort target |
|---|---|
| Acknowledgement | Within 5 business days of receipt |
| Initial triage | Within 15 business days of receipt |
| Critical remediation | Expedited handling, target 30 calendar days from confirmation |
| High remediation | 60 calendar days from confirmation |
| Medium remediation | 90 calendar days from confirmation |
| Low remediation | 180 calendar days from confirmation or an appropriate scheduled release |
| Progress updates | Normally every 30 calendar days during investigation, including while awaiting information |
| Public disclosure | Coordinated case by case |

These are operational goals, not contractual service levels. Count from the day after the event. Business days are Monday through Friday in Italy, excluding national holidays. Original receipt dates, missed targets and communication obligations carry forward. Remediation targets refer to making a correction available, not completing installation at every site. Critical reports and credible active exploitation receive immediate priority without waiting for confirmation. We distinguish technical severity from confidence in the evidence, deployment context and remediation priority. We prefer CVSS 4.0 for new assessments where justified and retain existing 3.1 assessments without numerical conversion. When publishing a score, we identify the version and vector. For an eligible vulnerability without a CVE, a maintainer may separately request one through GitHub’s CNA process. Assignment is not automatic.

Evidence, complexity, dependencies, available mitigations, compatibility, protocol requirements and applicable obligations may change the timetable. If we expect a significant delay, we aim to explain why privately, share safe interim guidance and give a next update date. Missing information does not pause progress updates.

## Disclosure and good-faith research

Please coordinate disclosure with us. We weigh the availability of fixes or mitigations, ongoing exposure, active exploitation, downstream coordination and legal obligations. An early warning may be appropriate. We ask before crediting reporters publicly and respect requests for anonymity. No financial reward is promised.

Test only isolated systems you own or have explicit permission to assess. This policy grants no permission to test production systems, third-party services or other tenants. Avoid service disruption, social engineering, persistence and access to others’ data. If you encounter sensitive information, stop, avoid retaining or sharing it, and notify us privately.

For good-faith research within these boundaries, the project does not intend to pursue legal action over the research itself. This statement offers no legal immunity and cannot bind third parties, override law or authorize access to someone else’s systems.

For version-specific controls and limitations, see [release documentation](https://docs.clavex.eu/reference/verification.html). The [historical pre-release security note](https://github.com/clavex-eu/clavex/blob/main/security/advisories/CLAVEX-2026-001.md) remains available separately.
