# Security policy

## Supported versions

Carrack is before 1.0: security fixes go into the latest release line only, as a patch release, and onto `main`.

| Version | Supported |
| --- | --- |
| 0.1.x (latest) | Yes |
| Anything older | No: upgrade to the latest release |

Container images (`ghcr.io/willothy/carrack`, `carrack-cloud`, `carrack-dashboard`) are rebuilt for every release, so a
fix in a dependency or base image ships in the next patch release. Carrack Cloud, the hosted service, is always on
the latest code.

## Reporting a vulnerability

**Do not open a public issue, discussion, or pull request for a vulnerability.**

Report it privately through GitHub's security advisories:
[Report a vulnerability](https://github.com/willothy/carrack/security/advisories/new) (the **Security** tab, then
**Report a vulnerability**). Include what you can of:

- the affected component (registry server, `carrack-cloud`, dashboard, Helm chart, release artifacts) and version
  or commit;
- the impact as you understand it, and the deployment shape it needs (full self-hosted, linked, or hosted; which
  metadata backend; redirects, pull-through caches, SSO, or Carrack Cloud in use);
- steps to reproduce, or a proof of concept;
- whether it is already public or being exploited.

We will not take legal action against research done in good faith that stays within this policy: test only against
your own deployment (never Carrack Cloud's production tenants or other people's data), do not degrade the service for
others, and give us the time below to fix it before you disclose.

## What happens next

| Step | Target |
| --- | --- |
| Acknowledge the report | 3 business days |
| Initial assessment: confirmed or not, severity (CVSS 3.1), affected versions | 7 days |
| Fix released, critical severity | 7 days after confirmation |
| Fix released, high severity | 30 days |
| Fix released, medium and low severity | 90 days, or the next release |
| Public advisory | With the fix release; at most 90 days after the report unless we agree otherwise |

We keep you informed in the advisory's private thread, credit you in the advisory unless you ask us not to, and
request a CVE through GitHub for anything that affects a release. Fixes for vulnerabilities in a dependency follow
the same targets once a fixed version of the dependency exists.

## Scope

In scope: everything in this repository (the `carrack` and `carrack-cloud` binaries, every crate, the dashboard,
the Dockerfiles, the Helm chart and deploy files, the GitHub Actions workflows) and the release artifacts they
produce. [docs/security.md](docs/security.md) is the threat model: what Carrack defends, against whom, and the gaps
we already know about. A report that one of its stated mitigations does not hold is especially welcome.

Out of scope: findings that need an already-compromised operator credential, instance administrator token,
encryption key, or the metadata database; denial of service by volume alone; and missing hardening headers with no
demonstrated impact.

## Verifying releases

Every image is signed with cosign (keyless, from this repository's release workflow) and carries SBOM and SLSA
provenance attestations; every binary archive is covered by a signed `SHA256SUMS` and a GitHub build provenance
attestation. [docs/releasing.md](docs/releasing.md#verifying-a-release) has the commands.
