# Sekurova

**One list of security issues from every scanner you run and every report you import, with the
duplicates merged and the evidence kept.** Formerly called Bulwark.

[![CI](https://github.com/rago12bit/cybernatics/actions/workflows/ci.yml/badge.svg)](https://github.com/rago12bit/cybernatics/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/rago12bit/cybernatics/badge)](https://securityscorecards.dev/viewer/?uri=github.com/rago12bit/cybernatics)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

[Documentation](https://rago12bit.github.io/cybernatics/) ·
[Quickstart](docs/quickstart.md) ·
[API reference](docs/api.md) ·
[Release 3.2.0](docs/release-notes-v3.2.0.md) ·
[Changelog](CHANGELOG.md)

---

## Why

Run five security scanners on one repository and you get five reports that disagree on names,
severities and file paths, and repeat each other. Two dependency scanners report the same advisory;
two code scanners flag the same line under different rule ids. Someone has to read all of it to find
the few things that matter.

Sekurova runs the scanners for you, each in a locked-down container, imports the reports of tools it
doesn't run, and merges what is the same defect into one **Issue** that keeps every tool's evidence.
Each Issue is mapped to CWE and the OWASP Top 10 and ranked by how likely it is to be exploited.
You then triage, assign, accept, fix and report on that one list.

On five well-known vulnerable applications, the five default scanners reported **2,552** findings;
after merging, **1,824** remained, **28.5% fewer** ([benchmark](benchmarks/README.md)). How much a
project shrinks depends on what it is: across a 25-repository corpus it was 19.9% for deliberately
vulnerable apps and 1.3% for ordinary projects. Whether every merge is right has not been measured
yet ([Evidence](#evidence)).

## Quickstart

You need Docker with Compose. The first build downloads the scanners' vulnerability databases
(about 1.4 GB for Trivy).

```bash
./scripts/init-env.sh                       # writes .env with random secrets
./scripts/gen-mtls-certs.sh                 # certificates for the services' mutual TLS to Postgres
docker compose --profile scanners build     # the app and every scanner image, built locally
docker compose up -d
```

Open **http://localhost:3010**. The first page is a sample report. To scan your own code, go to
**/app** and sign in with the `SEKUROVA_API_TOKEN` from `.env`, or make yourself the first admin and
sign in through your identity provider ([how](docs/identity.md#the-first-admin)):

```bash
docker compose exec api sekurova users add --org-id 00000000-0000-0000-0000-000000000000 \
  --email you@example.com --role admin
```

**Only the command line, no server:**

```bash
pip install -e ".[dev]"
sekurova scan https://github.com/OWASP/NodeGoat          # a Git URL, a directory, or a .zip/.tar.gz
sekurova scan . --format sarif -o results.sarif          # also json, html, pdf
sekurova precommit install                               # stop secrets before they are committed
```

**In GitHub Actions**, commenting only what a pull request introduces
([inputs](docs/github-action.md)):

```yaml
- uses: actions/checkout@v4
- uses: rago12bit/cybernatics@main   # pin a release tag or a commit SHA
```

## What you get

| | |
|---|---|
| **Scanning** | Five scanners by default: Bandit, Semgrep CE, Gitleaks, Trivy and OSV-Scanner. Six more on request: Grype, Checkov, gosec, Dockle, Opengrep and Syft. Unchanged files are served from a cache. |
| **Importing** | 14 report formats (SARIF, CycloneDX, SPDX, OSV, ZAP, Nuclei, Burp, Nessus, OpenVAS, Grype, Trivy, Snyk, GitLab, Checkov) and a mapper for any JSON, CSV or XML. A reimport tells you what is new, unchanged, reopened and closed, and can be undone. [Guide](docs/ingest-api.md) |
| **Merging and ranking** | Duplicates across tools become one Issue. The risk score combines severity, EPSS, the CISA KEV catalogue and whether your code reaches the vulnerable package. [Risk score](docs/risk-score.md) · [Reachability](docs/reachability.md) |
| **Managing** | One Issues list across all projects, with a query language, saved views and bulk changes. Owners, SLAs, risk acceptance with a second approver, notes and mentions, retests, pen-test engagements, and rules that act on events. [Issue search](docs/issue-search.md) |
| **Exposure** | A component inventory, advisories matched against it, VEX statements backed by evidence, and compliance mappings. [VEX](docs/vex.md) · [Compliance](docs/compliance.md) |
| **Reporting** | Dashboards, a report builder with scheduled and shared reports, and exports to PDF, HTML and SARIF. [Reports](docs/reports.md) |
| **Running apps** | DAST with ZAP and Nuclei, only against sites you have proved you control (a DNS record or a file on the site, checked again before every run), through a proxy that reaches that one host. [ADR-0035](docs/adr/0035-dast-scanning.md) |
| **Fixing** | A fix agent proposes a patch, re-runs the scanners and your tests, and opens a pull request only after a person approves it. `/fix` on a pull request does the same for what that PR introduced. [Verified fixes](docs/verified-fix-agent.md) · [/fix](docs/fix-on-pull-requests.md) |
| **Integrations** | GitHub Action, pre-commit hook, VS Code extension, an MCP server for your own AI assistant, DefectDojo, Jira and GitHub Issues connectors, and Slack, Discord, Teams and webhook notifications. [Action](docs/github-action.md) · [MCP](docs/mcp.md) |
| **Teams** | Organizations isolated by Postgres row-level security, sign-in with OIDC or SAML, SCIM provisioning, roles per organization, business unit and project, scoped API tokens, and your own scanners as signed plugins. [Sign-in and roles](docs/identity.md) · [Plugins](docs/plugins.md) |

## How it works

![Architecture: a client submits a repository to the API; a worker runs sandboxed scanners; results are normalized, merged, mapped and stored](docs/architecture.svg)

1. **Fetch.** A Git URL is cloned only from allowed hosts, over https, from a public address; an
   archive is unpacked with size, count and path checks.
2. **Scan.** Each scanner runs in its own container:
   `--network=none --read-only --cap-drop=ALL --user=10001 --security-opt=no-new-privileges`, with
   memory, CPU and process limits and the code mounted read-only. Its output is read back as a plain
   file of limited size, never through a link.
3. **Normalize.** Every tool's output becomes the same finding shape, with CWE and OWASP mappings.
4. **Merge.** Findings that describe the same defect (the same package and advisory, or the same
   file, weakness and nearby line) are joined into one Issue
   ([ADR-004](docs/adr/0004-fingerprinting-and-correlation.md)).
5. **Rank.** Each Issue gets a 0-100 risk score, with the factors behind it, from severity,
   exploitation data and reachability.
6. **Track.** Issues persist across scans: new, fixed, reintroduced, accepted.

The service is FastAPI with Celery workers, over Postgres 16 (pgvector, forced row-level security),
Redis, an S3-compatible object store and OpenBao. The web app is Next.js. The fix agent runs on
Temporal. Every design decision is written down as an [ADR](docs/adr/).

## Security

- **Tenants are separated in the database.** Postgres row-level security filters every table, and a
  person limited to some projects runs as a database role that cannot see the others. This is tested
  against real Postgres on every push.
- **Roles are checked per project.** A person's role on the project a request names decides what they
  may do, and whatever the request changes must belong to that project.
- **Untrusted input stays sandboxed.** Scanner output and uploaded reports are parsed in a locked-down
  container; XML entity tricks and oversized or truncated files are refused. The parsers are fuzzed
  nightly.
- **Requests and outbound calls are bounded.** Each token or session may make 600 requests a minute,
  an address that keeps sending bad credentials is stopped, and every request body has a size limit
  applied before sign-in is checked ([rate limits](docs/identity.md#rate-limits)). Addresses a
  person supplies (Git URLs, webhooks, connectors, a site's ownership check) are fetched over https
  from public addresses only.
- **The supply chain is pinned.** Every image is built here or pinned by digest; scanners are built
  from signature-checked releases or from Go source checked against Go's checksum database; plugins
  run only the image whose Sigstore signature was verified; GitHub Actions are pinned by SHA.
- **Secrets are encrypted.** Raw scanner output is envelope-encrypted per organization and can be
  crypto-shredded; integration credentials are encrypted when `SEKUROVA_SECRETS_KEY` is set; the
  services connect to Postgres with client certificates.

> **Before you put it on the internet:** serve it over https through a reverse proxy, and set
> `FORWARDED_ALLOW_IPS` to that proxy's address so the rate limits count each client and not the proxy.
> The limits are not applied while Redis is down. Keep `SEKUROVA_API_TOKEN`, which can do everything, for
> automation you control, and give people accounts or scoped tokens. Read the
> [known limits](SECURITY.md#known-limits-please-read-before-deploying) first.

More: the [threat model](docs/THREAT-MODEL.md) (including what is still open), the
[OWASP ASVS Level 2 self-assessment](docs/ASVS-SELF-ASSESSMENT.md), and [SECURITY.md](SECURITY.md)
for reporting a vulnerability.

## Evidence

Every number below has a script and a committed result. The complete table, including the results
that don't flatter the project, is [docs/evaluation-v3.md](docs/evaluation-v3.md).

**Measured**

| What | Result |
|---|---|
| Duplicate reduction, 5 vulnerable apps | 2,552 → 1,824 findings, **28.5%** (6.9% to 49.2% per app) |
| Duplicate reduction, 25-repository corpus | **19.9%** for vulnerable apps, **1.3%** for ordinary projects |
| Ranking, OWASP Benchmark (2,894 Semgrep findings) | Top 20: 63.3% real by risk score, 52.4% by severity alone. The 95% interval of the difference (−6.4 to +28.3 points) includes zero, so the gain is not shown to be real |
| Report parsers vs. DefectDojo | 156 sample reports across 10 parsers all parse and agree, apart from 12 recorded differences and 2 deliberate refusals |
| Advisory matching vs. osv-scanner | 21,619 of 21,721 package versions agree; each of the 102 differences is explained |
| Speed | Dashboards under 300 ms at p95 over a million findings; Nessus imports at about 2,400 findings a second |
| SAML attacks | 13 of 13 refused, each for its own reason |

**Not measured yet**

- **Merge accuracy.** Whether each merge joins one real defect needs hand-labelled pairs. The study
  is built and waiting for labels ([protocol](docs/evaluation-merge-accuracy.md)).
- **Usability.** No study with real users has run ([plan](docs/ux-study.md)).
- **AI quality.** The fix agent, `/fix` and the triage assistant have not been run against a real
  model.
- **VEX proposals.** The blind review of 100 proposals has not happened.
- **Firecracker** sandboxing for the fix agent's test runs is built but needs Linux with KVM.

## Status

Version **3.2.0** ([what changed](docs/release-notes-v3.2.0.md)). Every planned feature is built and
tested, and CI runs it against real scanners, Postgres, ZAP, Nuclei, Sigstore and Keycloak. The
GitHub App and the commercial identity providers (Google, Entra ID, Okta) have only been tested
against stand-ins.

## Repository

| Path | What |
|---|---|
| `core/` | scanning, parsing, merging, issues, rules, identity, DAST, the fix agent |
| `api/` | the FastAPI service |
| `cli/` | the `sekurova` command |
| `web/` | the Next.js web app and the public site |
| `docker/` | one Dockerfile per scanner and service image |
| `migrations/` | Alembic migrations (Postgres 16 or later) |
| `tests/` | unit tests (SQLite) and integration tests (real Postgres, scanners, Keycloak, ZAP, Nuclei) |
| `benchmarks/` | benchmark scripts and committed results |
| `docs/` | the documentation site, ADRs and verification records |
| `action/`, `extensions/vscode/`, `helm/`, `examples/` | the GitHub Action, the VS Code extension, the Helm chart, an example plugin |

## Development

```bash
pip install -e ".[dev]"
ruff check . && black --check . && mypy        # lint, format and types: what CI runs first
pytest                                          # unit tests, 80% coverage enforced
cd web && npm ci && npm test && npm run typecheck
pip install -e ".[docs]" && mkdocs serve        # the documentation site
```

Integration tests run when their services are available: set `SEKUROVA_RLS_TEST_DATABASE_URL` for
Postgres (the exact setup is in `.github/workflows/ci.yml`), build the scanner images for the Docker
tests, and set `SEKUROVA_KEYCLOAK_URL` for sign-in. CI runs all of them.

A change needs a test that fails without it. Commits follow
[Conventional Commits](https://www.conventionalcommits.org). Start with
[CONTRIBUTING.md](CONTRIBUTING.md); adding a scanner is described in
[docs/adding-a-scanner.md](docs/adding-a-scanner.md).

## License

[Apache-2.0](LICENSE). The licences of everything Sekurova uses or ships are in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). Semgrep's community rules may not be offered as
a hosted service ([ADR-006](docs/adr/0006-semgrep-rules-licensing.md));
`SEKUROVA_HOSTED_MODE=1` switches to Opengrep with Sekurova's own rules
([ADR-0038](docs/adr/0038-hosted-mode-opengrep.md)).
