# ADR-0060: The product is called Sekurova

Status: Accepted (2026-12-31). Supersedes [ADR-0008](0008-naming-and-distribution-names.md).

## Context
"Bulwark" is already the name of several security businesses, among them Bulwark Technologies, a
cybersecurity company in India, where this product will be sold. The owner chose **Sekurova**. On
2026-12-31 the name was free as a .com domain, a GitHub account and on PyPI and npm (also
`sekurova-scan`), and a web search found no company using it. The company and trademark registers were
not checked.

## Decision
Everything a person sees or types is renamed: the product name, the `sekurova` command, `SEKUROVA_`
settings, the `sekurova-scan` package, container images, the Helm chart, the VS Code extension, metrics,
HTTP headers and API tokens.

**Old names that are still accepted,** because something outside this repository may hold them:
`BULWARK_` settings, the `bulwark` command, `bulwark_` tokens, the `X-Bulwark-Org` header, plugins
registered under `bulwark.scanner_adapters`, `.bulwarkignore`, `_bulwark-challenge` and
`bulwark-verification.txt` domain checks, and jobs already queued. Webhooks carry the old signature
headers as well as the new ones. `tests/unit/test_renamed_from_bulwark.py` covers them.

**Internal names that did not change,** because they identify data that already exists and no user sees
them: the Postgres database, its roles (`bulwark_app`, `bulwark_api`, `bulwark_worker`,
`bulwark_fixagent`, `bulwark_guest`) and their certificates; the Compose project, which names the data
volumes; the `bulwark-artifacts` bucket; OpenBao paths under `bulwark/`; the Temporal task queue; the
hidden markers in pull request comments; and the names that identify a finding from one scan to the next
(the Opengrep rule ids, `bulwark-typosquat`, `bulwark-image.tar` and the SARIF fingerprint key).

Migrations, past changelog entries and release notes, blog posts, dated verification records and
recorded benchmark and test data keep the name the product had when they were written.

## Consequences
- Renaming an internal name later needs a data migration, not a search and replace.
- The accepted old names can be removed in a major version.
