# Importing reports

Sekurova can take findings from tools it does not run: a SARIF file from CodeQL, a CycloneDX file with
a `vulnerabilities` section, a scan from another scanner. It is one endpoint, and **importing is
reimporting with an empty history**: the first upload into a *Test* creates everything; every later
one is compared with the previous one and tells you what changed.

```bash
curl -H "Authorization: Bearer $TOKEN" \
  -F project=$PROJECT_ID \
  -F file=@codeql.sarif \
  $SEKUROVA/v2/ingest
# 202 {"import_id": "...", "status": "queued", "parser": "sarif", "confidence": 0.99, ...}

curl -H "Authorization: Bearer $TOKEN" $SEKUROVA/v2/imports/$IMPORT_ID
# {"status": "applied", "counts": {"new": 38, "unchanged": 212, "reopened": 4, "closed": 17, ...}}
```

The call returns `202` at once; a worker reads the file and applies it. Poll `GET /v2/imports/{id}`
until `status` is `applied`, `previewed` or `failed`.

## Formats

| Parser | Reads | Produces findings from |
|---|---|---|
| `sarif` | SARIF 2.1.0 | `runs[].results[]` |
| `cyclonedx` | CycloneDX JSON or XML | `vulnerabilities[]`, each resolved to the component it `affects` |
| `osv` | OSV-Scanner JSON | `results[].packages[].vulnerabilities` |
| `spdx` | SPDX 2.x JSON | nothing: see below |
| `zap` | OWASP ZAP XML or JSON report | each `alertitem`, one finding per URL it was seen at |
| `nuclei` | Nuclei JSONL or JSON array | each result, one finding per matcher that fired |
| `burp` | Burp Suite XML issue export | each `<issue>` |
| `nessus` | Nessus `.nessus` XML; Nessus Pro and Tenable.io CSV | each plugin on each host and port |
| `openvas` | OpenVAS / Greenbone XML or CSV | each result (an NVT on a host and port) |
| `grype` | Grype JSON (`-o json`) | each match, read by the same function a Grype scan uses |
| `trivy` | Trivy JSON: image, filesystem, repository, Kubernetes (both layouts), the old bare list | vulnerabilities, misconfigurations and secrets; licences are counted, not imported |
| `snyk` | `snyk test --json` (Open Source and Container), one project or a list | each vulnerability, severity from its CVSS score |
| `gitlab` | GitLab security reports: SAST, dependency, container, secret detection, DAST, API fuzzing | each record, classified by where it is (file, package, URL) |
| `checkov` | Checkov JSON, one framework or a list | each failed check, read by the function a Checkov scan uses |

The format is detected from the file; if detection is not confident (below 90%) the call is refused
with the candidates and you pass `parser=` yourself. `GET /v2/parsers` lists what is available.

**A package list is not a clean bill of health.** An SBOM (any SPDX file, or a CycloneDX file with no
`vulnerabilities` section) lists what is *in* a project, not that it is free of vulnerabilities. So
such a file imports no findings and **can never close anything**, even with `close_missing=true`
(the import says so in its `warnings`).

### Ported parsers (DefectDojo)

`zap`, `nuclei`, `burp`, `nessus`, `openvas`, `grype`, `trivy`, `snyk`, `gitlab` and `checkov` are derived from [DefectDojo](https://github.com/DefectDojo/django-DefectDojo)'s
parsers (BSD-3-Clause; the notice is in `THIRD_PARTY_LICENSES.md`) and are tested against DefectDojo's
own sample reports and the results its tests expect. Three things differ on purpose:

- **One finding per place.** DefectDojo folds a ZAP alert hit at fifty URLs into one finding with
  fifty endpoints. Here each URL is its own finding and its own Issue (ADR-0041), so fixing one place
  closes that place and not the others. Counts after an import are of Issues, so they are higher than
  DefectDojo's for the same file.
- **An unknown severity is Info**, and the import says how many findings it applied to. (DefectDojo's
  Nuclei parser makes it Low.)
- **An empty Nuclei file closes nothing.** Nuclei writes an empty file when it finds nothing, but an
  empty upload is also what a failed export looks like, so an empty file imports nothing and is
  refused the right to close (with a warning). Export JSON (`-json-export`), which writes `[]`, to
  record a clean run.

Request and response bodies in a ZAP or Burp report are not stored; the finding keeps the method,
parameter, attack, evidence and one line each of the request and response.

Three more differences in the vulnerability scanners: **Trivy licence findings are not imported**
(DefectDojo makes a finding of each); **Snyk Code is SARIF**, so upload it with `sarif`; and
**one vulnerability in one package at two paths is one Issue** (its Issue is package, version and
vulnerability; each path keeps its own finding). A Trivy report is also shown the CVSS score of the
source that decided its severity, not always NVD's.

**GitLab:** one parser for GitLab's five report types. A record is classified by its location (a
dependency is a package, a hostname a web target, a commit a secret, a file with lines code), because
v15 reports leave `category` out; GitLab's own `id` is not an identity (it is recomputed); an
Unknown or Undefined severity is Info and the title says so; coverage-fuzzing crashes, which have no
place in code or on the web, are skipped and counted. **A DAST finding's place is host and route, not
HTTP method**: `GET` and `DELETE` of one URL with the same check are one Issue (ADR-0041).

**When a scanner report may close Issues.** A report is evidence of what was fixed only if the scan
finished and reached something, so these close nothing (the import says so in its `warnings`):
an OpenVAS scan whose `scan_run_status` is not `Done`, an OpenVAS or Nessus report that scanned no
hosts, and a CSV with a header and no rows. An OpenVAS export made with a severity filter
(`levels=hm`) is imported with a warning, because what the filter hides will read as fixed.
A CSV cut exactly between two rows cannot be told from a shorter CSV; any other cut is an error.

**A report that covers fewer hosts than the last one will list the missing hosts' Issues as closed.**
Closing is scoped to the Test, not to the hosts a report covers, and the preview shows the count
before anything is saved -- so read "closed" before you confirm, or import each scan range into
its own Test.

Burp reports start with an internal `<!DOCTYPE issues [<!ELEMENT ...>]>`; the `burp` parser admits
that and nothing more (an entity declaration or an external DTD is still refused).

## Formats without a parser: the universal mapper

For a JSON, CSV or XML report nothing above reads, write a **mapping**: where each field lives in the
file. A saved mapping is a parser -- deterministic, run in the same sandbox, and imported with
`parser=universal:<id>` ([ADR-0043](adr/0043-universal-mapper.md)).

| | |
|---|---|
| `POST /v2/mappings/analyze` | a sample (at most 2 MB): where its records are, each field's path with examples, and a **draft** mapping |
| `POST /v2/mappings/preview` | a sample and a mapping: the issues it would produce, by severity; saves nothing |
| `POST /v2/mappings` | save it (`name`, `spec`); saving the same name again adds a version |
| `GET /v2/mappings`, `GET /v2/mappings/{id}` | saved mappings (latest version), one version with its history |

```json
{"format": "json", "source": "acme-scanner", "records": "$.results[*]", "category": "sast",
 "fields": {"title": "$.name", "severity": "$.risk", "path": "$.location.file",
            "line": "$.location.line", "rule": "$.check_id", "cwe": "$.cwe"},
 "severity_map": {"p1": "CRITICAL", "p2": "HIGH"}}
```

Paths are small on purpose: `$`, `.key`, `["key"]`, `[0]`, `[*]` for JSON; `child/sub`, `@attr`
and `.` for XML (namespaces ignored); a column name for CSV. Fields: `title` (required), `severity`,
`description`, `path`, `line`, `rule` (the tool's id for the check), `cwe`, `cve`, `url` (a web
finding: `category: dast`), `package`, `version`, `ecosystem` (a dependency: `category: sca`),
`recommendation`, `references`. A severity that is neither in `severity_map` nor a common word nor a
0-10 score imports as Info, and the import says how many.

The **draft** comes from the model when one is configured (`SEKUROVA_LLM_ROUTE_MAPPER`, the gateway's
usual routing and privacy mode), otherwise from field names. The model sees the sample's description,
never the file; any path it names that the sample does not have is dropped, and the draft says so. A
person saves the mapping; imports never involve a model. When an upload is not recognised, saved
mappings that fit it are listed among the `detected` candidates, but one is only used when named.

## Connectors: pulling from other systems on a schedule

A connector pulls a source's open findings on a schedule and imports them into its own Test, exactly
like an upload: new, unchanged, reopened, closed ([ADR-0045](adr/0045-connectors.md)). The
**Connectors** screen shows each one's health.

| Kind | Pulls | Needs |
|---|---|---|
| `github_code_scanning` | open code scanning alerts | the GitHub App installed on the repo, *Code scanning alerts: read* |
| `github_dependabot` | open Dependabot alerts | the GitHub App, *Dependabot alerts: read* |
| `gitlab` | detected and confirmed vulnerabilities (GraphQL) | a `read_api` token, Developer role, GitLab Ultimate |
| `defectdojo_import` | a product's active, non-duplicate findings | a DefectDojo API v2 key that can read the product |
| `defectdojo_export` | *pushes* the project's open Issues as SARIF, to `engagement_id` or to `product_name` + `engagement_name` (created, with `product_type_name`, default "Sekurova") | a key that can import scans into the engagement |

```bash
curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" $SEKUROVA/v2/connectors \
  -d '{"project_id": "'$PROJECT_ID'", "kind": "gitlab", "name": "GitLab payments",
       "config": {"base_url": "https://gitlab.com", "project": "acme/payments"},
       "credential": "glpat-...", "interval_minutes": 360}'
```

`GET /v2/connectors` lists them with `status` (`never_run`, `ok`, `empty`, `failing`, `disabled`) and a
`warning`; `POST /v2/connectors/{id}/run` runs one now; `PATCH` turns one off, changes its interval or
rotates its credential. The credential is never returned; `credential_store` says whether it is in
OpenBao or, without OpenBao, unencrypted in the database.

Two pulls are never applied: one that did not complete (a page failed), and one that comes back empty
after earlier pulls returned items -- that usually means the credential lost access, so nothing is
closed and the connector shows "fetched nothing". Set `close_on_empty` if an empty pull should close.

## Matching: how findings become Issues, per source

Every source is matched into Issues by its fingerprint until a project chooses otherwise. A choice
is made per project **per source** (the tool that reported the finding: `nessus`, `zap`,
`semgrep-oss`), from five strategies -- `fingerprint_v2` (the default), `tool_id`, `hash_fields`,
`tool_id_or_hash`, `package` -- and is always previewed first ([ADR-0042](adr/0042-dedup-strategies-per-source.md)):

| | |
|---|---|
| `GET /v2/projects/{id}/dedup` | each source of the project, its strategy, version, and the suggestion |
| `POST /v2/projects/{id}/dedup/preview` | the dry run: "would merge 75 issues into 9 and split none"; changes nothing |
| `POST /v2/projects/{id}/dedup/apply` | make exactly the previewed change (send the preview's `digest`); 409 if the project moved |
| `GET /v2/projects/{id}/dedup/history` | every version of every setting, with who, why and what it did |

Applying merges and splits existing Issues. Occurrences are never lost, tickets and fix runs follow
the surviving Issue, and a merge that would hide an open Issue behind a triage decision reopens it for
triage instead. `GET /v2/parsers` names the strategy each source suggests. On `POST /v2/ingest`,
`wait_for_dedup=true` holds the response until the import has been matched (up to 20 s).

## Where it goes

A **Test** is the thing a later upload is compared with. By default an upload goes into the project's
standing `import` engagement, in a Test named for the format. Name it yourself to keep tools apart:

```bash
curl ... -F project=$PROJECT_ID -F test="Nessus external" -F file=@scan.sarif $SEKUROVA/v2/ingest
curl ... -F project=$PROJECT_ID -F engagement_type=assessment -F engagement_name="Q3 pentest" ...
curl ... -F test_id=$TEST_ID ...            # into an existing Test
```

`engagement` takes an engagement id within the project. Other organisations' ids read as not found.

## What the four counts mean

| Count | Meaning |
|---|---|
| `new` | matches no Issue yet: a new Issue is created |
| `unchanged` | matches a live Issue |
| `reopened` | matches a fixed Issue: it is back (state `reintroduced`) |
| `closed` | the previous upload had it, this one does not, `close_missing` is on, and **no other source still reports it**: the Issue becomes `fixed` |

`detached` is a fifth number: Issues this file stopped listing that stay open because another source
(a scan, another Test) still reports them. They are not fixed, so they are not "closed".

`close_missing` (default true) closes what this Test's previous upload had and this one lacks.
`scope=test` (default) considers only this Test, so one tool's report cannot close another tool's
findings; `scope=engagement` considers every Test in the engagement.

## Preview before you commit

`-F preview=true` parses and counts but saves nothing and keeps the file; the import ends in
`previewed` with the counts and the reopened and closed Issue ids. Then
`POST /v2/imports/{id}/confirm` applies it, or `POST /v2/imports/{id}/cancel` discards it. A
preview nobody confirms is cancelled, and its file deleted, after 24 hours. The
preview and the import are the same computation, so the counts do not differ.

## Safety

- **The same file twice is a no-op.** Uploading a file identical to the Test's latest import returns
  `200` with the original's id and `duplicate: true`.
- **A file that cannot be read completely is refused, never applied.** Closing what a file no longer
  lists means a truncated file would look like "everything was fixed", so a truncated, malformed or
  over-limit file ends in `failed` with the reason and changes nothing.
- **Parsing happens in the scanner sandbox**: no network, read-only filesystem, no capabilities, a
  throwaway container. XML with a DTD or entities is refused outright.
- **Secrets are never stored.** A secret finding's snippet and any quoted value in its text are
  replaced before the finding is saved.
- **The most recent import into a Test can be reverted** (`POST /v2/imports/{id}/revert`). Issues are
  restored only if nothing has changed them since; anything newer is left alone and reported as
  `skipped`.
- Limits: `SEKUROVA_MAX_UPLOAD_BYTES` (default 100 MB), 64 levels of nesting, 60 s of parsing,
  500 000 findings per file. `SEKUROVA_INGEST_SANDBOX=0` parses in the worker instead of a container;
  that is for tests and local development only.

## Permissions

Importing needs the `ingest:write` scope and reading needs `ingest:read`. They are separate from
`scans:write` on purpose: an import can close Issues, which starting a scan cannot.
