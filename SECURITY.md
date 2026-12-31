# Security policy

Sekurova scans code you do not trust, so its own security matters. Thank you for reporting problems.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting
(*Security* tab, *Report a vulnerability*) once the repository is public. Until then, email
ragh.gupta22@gmail.com. Include what you found, how to reproduce it, and the version or commit.

You can expect an acknowledgement within 5 working days. This is a single-maintainer project, so fixes are
best effort, but every credible report gets a written answer.

## Supported versions

Only the latest release and `main` (currently `3.x`). There are no backports yet.

## What Sekurova defends against

The full threat model, with the status of every threat, is in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).
The main controls that exist today:

| Threat | Control |
|---|---|
| A scanned repo attacks the scanner (code execution, escape) | One container per scanner: no network, read-only filesystem, all capabilities dropped, non-root, memory/CPU/PID limits, target mounted read-only, dependencies never installed ([ADR-002](docs/adr/0002-docker-isolation-strategy.md)) |
| Malicious archives (zip-slip, symlinks, bombs) | Size, file-count and depth limits; symlink and path-traversal rejection |
| Git URL abuse (SSRF, local file access) | https only, host allowlist, public-IP check with IP pinning, no redirects, submodules or hooks |
| Secrets echoed by a scanner into reports | Gitleaks `--redact`, cross-tool redaction, raw output withheld when secrets are found |
| Malicious scanner output rendered in the UI | All scanner data is rendered as text, never HTML; per-request-nonce CSP (`web/tests/xss.test.tsx`) |
| Unauthenticated API use | A token or a signed-in session on every endpoint but `/healthz`, the sign-in routes, signed download and report links, and the webhooks (which check a signature or a secret); request bodies are size-limited before they are read; the API refuses to start without a strong token |
| One person reaching another project's or organization's data | Roles per organization, business unit and project; Postgres row-level security under every query ([ADR-0013](docs/adr/0013-tenancy-row-level-security.md)) |

## Known limits (please read before deploying)

- **Rate limits count by client address when there is no credential.** The API limits requests per
  token or session and stops an address that keeps sending bad credentials
  ([docs/identity.md](docs/identity.md#rate-limits)). Behind a reverse proxy, tell uvicorn which proxy
  to trust (`FORWARDED_ALLOW_IPS`), or every caller without a credential shares the proxy's address and
  one budget. The limits fail open if Redis is down.
- **The shared token can do everything.** `SEKUROVA_API_TOKEN` is the deployment's own key: every
  organization, every permission, no person's name in the audit log. Keep it for automation you
  control, and give people accounts or scoped tokens.
- **Docker socket proxy.** The worker reaches Docker through `docker-socket-proxy`. That is much narrower
  than the raw socket, but a compromised worker could still start containers with host bind mounts.
  Production needs a dedicated runner host, rootless Docker or gVisor
  ([ADR-002 amendment](docs/adr/0002-docker-isolation-strategy.md)).
- **Semgrep rules licence.** Do not offer a hosted service built on the bundled Semgrep rules
  ([ADR-006](docs/adr/0006-semgrep-rules-licensing.md)).
- **Findings are not verdicts.** Scanners produce false positives and miss things. Sekurova measures
  duplicate reduction, not accuracy.

## Scope

In scope: this repository's code, its Docker images and compose file, and the web UI. Out of scope:
vulnerabilities in the upstream scanners (report those to their projects), and findings about the
deliberately vulnerable repositories used in benchmarks and tests.
