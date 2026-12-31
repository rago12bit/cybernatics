# Advisory matching, checked against osv-scanner (Week 68, plan §46.2, §60)

Plan §46.2: "Getting range matching right is the hard part; test it against osv-scanner on the same
SBOMs." This is that test: what was run, what agreed, and every case that did not.

## Method

`scripts/osv-crosscheck.py`, seed 68:

1. **The same data for both.** OSV's per-ecosystem dumps for PyPI, npm, Go and Maven, downloaded
   once on 6 October 2026 (the `all.zip` files, 276 MB). osv-scanner reads them as its offline
   database (hard links in its cache layout, `--offline --offline-vulnerabilities`, so it downloads
   nothing); Sekurova ingests the same files through `feeds.update_osv`.
2. **The hard versions.** For up to 1,000 packages per ecosystem that advisories name, every version
   at a range boundary (each `introduced`, `fixed` and `last_affected`) and up to three listed
   affected versions: where range matching goes wrong. One CycloneDX SBOM per ecosystem.
3. **Both matchers, both paths in Sekurova.** osv-scanner 2.6.0 (Google's release binary,
   SHA-256-verified) on each SBOM. Sekurova twice: `affects()` directly, and the real path -- the
   SBOM recorded as a project's inventory, matching run by the inventory, impacts read back from the
   database -- so the stored answer is checked too, not only the function.
4. **Compared per package and version**: the set of advisory ids each says apply.

## Results

| Ecosystem | Advisories in the dump | Package versions | Agree | Differ | Matches, Sekurova | Matches, osv-scanner |
|---|---|---|---|---|---|---|
| PyPI | 26,080 | 4,903 | 4,888 | 15 | 83,769 | 83,717 |
| npm | 229,998 | 1,584 | 1,583 | 1 | 2,031 | 1,720 |
| Go | 9,491 | 4,960 | 4,879 | 81 | 131,902 | 131,412 |
| Maven | 7,168 | 10,274 | 10,269 | 5 | 166,976 | 166,908 |
| **All** | | **21,721** | **21,619 (99.5%)** | **102** | **384,678** | **383,757** |

**osv-scanner never reports an advisory Sekurova misses.** In all 102 differences Sekurova reports
more. Sekurova's stored matches equal its direct evaluation everywhere except one Go package (below).
The full report, every difference listed, is `benchmarks/advisories/osv-crosscheck-2026-10-06.json`.

## Every difference

- **Go, 80: module paths with capitals** (`github.com/QuantumNous/new-api`). osv-scanner 2.6.0
  reported no vulnerability for such a module at any version. Sekurova keeps the case and matches.
  This was a regression in osv-scanner (2.5.1 to 2.6.0, google/osv-scalibr#2455), not a reading of
  the purl specification as first written here; 2.7.1 matches these modules (re-checked below).
- **Go, 1: a record whose package name is a URL** (`https://github.com/filebrowser/filebrowser`).
  Bad data in the source; no package URL can name it, so it is in neither tool's results through an
  SBOM (Sekurova's direct evaluation matched it; its stored path, like osv-scanner, could not).
- **Maven, 5: Maven's own order.** `9.0.0-M1` and `9.0.0M1` against a range starting at
  `9.0.0.M1`, and Liferay's `7.3.1-1` against one starting at `7.3.1-ga2`. Maven 3.9.16's
  `ComparableVersion`, asked directly, says `9.0.0-M1 == 9.0.0.M1` and `7.3.1-1 > 7.3.1-ga2`: the
  versions are inside the ranges. osv-scanner's Maven ordering differs from Maven's here; Sekurova
  follows Maven. Three of the five (`9.0.0-M1`, `9.0.0M1`, `9.0.0-M11`) are spellings this test made
  up: Maven Central has `9.0.0.M1` and none of them. The two Liferay versions are published, and
  osv-scanner 2.7.1 still misses them (re-checked below). They are affected: the advisories say
  "Liferay Portal 7.3.1 through 7.4.2" and "7.3.2 through 7.4.3.111", and `7.3.1-1` and `7.3.2-1`
  are those releases on Maven Central. osv.dev and osv-scalibr order Maven versions by an edition of
  Maven's written specification, under which a range starting at `7.3.1-ga2` excludes `7.3.1-1`;
  Maven's `ComparableVersion` includes it.
- **PyPI, 15: versions PEP 440 calls equal.** Each is an affected entry with a GIT range, which both
  tools match by its explicit list of versions only; the list has `6.0` and the SBOM has `6.0.0`
  (or `2.0`/`2`, `2.8.0rc0`/`2.8.0-rc0`). osv-scanner compares the list as text (after dropping a
  leading `v`), Sekurova as versions; PEP 440, and PyPI, say they are the same release. All 52
  advisory matches behind these 15 were checked to be exactly this case. Why osv-scanner ignores
  those entries' ECOSYSTEM ranges was found later: a bug, not a rule (see "Re-checked" below).
- **npm, 1: a capitalised name** (`OpenClaw`, 311 advisories). Sekurova compares npm names in lower
  case (npm's own rule for new names, and the purl specification's); osv-scanner compares exactly.
  The capitals came from this test's SBOM, not from a real package: the advisories name `openclaw`,
  and the npm registry has only `openclaw`. A real SBOM names it in lower case, and both tools match.

## What the comparison changed in Sekurova

The first runs disagreed far more, and each cause was fixed rather than explained away:

1. **Timestamps.** OSV writes up to nine fractional digits; Python 3.10 reads three or six. Every
   record with another number was silently dropped (most of PyPI's). Now parsed with any number.
2. **Lenient semver** for npm and Go, as osv-scanner reads it: `19.03.0`, `2.62`, `9.6.0b1` are in
   OSV's own Go data.
3. **GIT ranges**: an entry with one is matched by its version list alone (probed: osv-scanner flagged
   0 of 40 versions inside such an entry's ECOSYSTEM range but missing from its list, 39 of 40 for
   entries without a GIT range). **This copied a bug.** osv-scalibr skipped every range of an entry
   once it met a GIT range, and fixed that on 2026-12-06 (commit `348577b7ef`, "don't skip
   'affected' entries entirely just because they have a GIT range"; not in a release as of
   osv-scanner 2.7.1). The OSV schema applies an ECOSYSTEM range whatever else the entry lists.
   **Sekurova does now (2026-12-11):** a version inside such an entry's range but missing from its
   list is matched, so Sekurova reports more than the counts above, which were measured before.
4. **PyPI legacy versions** (not PEP 440, such as Debian's `0.8.3ubuntu7.5`): ordered before every
   PEP 440 version, as setuptools did, instead of "could not compare".
5. **The version list compared as versions**, so `v1.6.5` is found in a list holding `1.6.5`.
6. **The stored path:** a verdict cache keyed by advisory instead of by package entry reused one
   range's "no" for the package's other ranges (OSV lists a package once per range); found by the
   unit tests, and the database comparison above was added so this class of bug is caught here too.

## Limits

- Four ecosystems; the plan says every one.
- The sample is boundary versions of advisory-named packages: harder than real SBOMs, not
  representative of them. Real projects' SBOMs were not available to compare.
- osv-scanner was run on CycloneDX SBOMs, not lockfiles; its lockfile readers were not compared.
- One snapshot of OSV's data, one osv-scanner version (2.6.0) for the full comparison. The
  re-check below ran only the cases that differed.

## Re-checked on osv-scanner 2.7.1 (11 December 2026)

Only the differing cases, not the full comparison. osv-scanner 2.6.0 and 2.7.1 (release binary,
SHA-256 checked against the release's `SHA256SUMS`), on the cases above: offline against OSV's
PyPI and Maven dumps of 10 December 2026, and online against the OSV API.

| Case | 2.6.0 | 2.7.1 | Why |
|---|---|---|---|
| Go, module paths with capitals (`0xJacky/nginx-ui@v1.99`, `1Panel-dev/1Panel@v1.10.1-lts`, `1Panel-dev/1Panel/core`) | nothing | 7, 14 and 3 advisories, the same ids Sekurova matched (online; no Go dump was fetched) | osv-scalibr#2455, fixed |
| PyPI, `wagtail` `6.0.0` (PYSEC-2024-86), `tensorflow-cpu` `2.8.0-rc0` (PYSEC-2022-101, -102) | missed offline | missed offline; the API reports all three | the GIT-range bug above; fixed in osv-scalibr, not yet released |
| Maven, Liferay `release.portal.bom` `7.3.1-1` (GHSA-w397-9p2j-6x23, from `7.3.1-ga2`), `7.3.2-1` (GHSA-3mfq-fp2f-vwqh, from `7.3.2-ga3`) | missed | missed, offline and through the API | osv.dev's Maven order puts `7.3.1-ga2` after `7.3.1-1`; Maven's puts it before. The advisories' own text ("7.3.1 through 7.4.2", "7.3.2 through 7.4.3.111") says these releases are affected, so OSV's version lists miss them |

PYSEC-2024-86 now also has an ECOSYSTEM range, `[6.0, 6.0.6)`, which plainly holds `6.0.0`; offline
osv-scanner still misses it, and still reports the same vulnerability under its alias
GHSA-jmp3-39vp-fwg8 (likewise GHSA-vq36-27g6-p492 and GHSA-gwcx-jrx4-92w2 for TensorFlow). So a user
sees the vulnerability, under one name instead of two.

**Liferay and Tomcat, Maven ordering (checked again the same day).** Not an osv-scanner bug, and not
Sekurova's either: the two order Maven versions differently, and the advisories' range events are not
the versions Maven Central publishes. osv.dev and osv-scalibr follow an edition of Maven's written
specification, which reads `7.3.1-ga2` as `7.3.1-2`, after `7.3.1-1`. Maven 3.9.16's
`ComparableVersion`, which Sekurova ports (ADR-0051), puts it before -- and, inconsistently, also
before `7.3.1-2`, its own canonical form of it (MNG-6420, MNG-7700). Which is right here is settled
by the advisories: "Liferay Portal 7.3.1 through 7.4.2" and "7.3.2 through 7.4.3.111" include
`7.3.1-1` and `7.3.2-1`, the releases Maven Central has. The same holds for Tomcat: advisories
starting at `8.0.0.RC1` (GHSA-mv42-px54-87jw, GHSA-wxcp-f2c8-x6xv) cover `8.0.0-RC1` to `8.0.0-RC10`,
which Maven orders as equal or later and OSV's order puts before the range.

Measured over OSV's whole Maven dump of 10 December 2026 (11,566 entries with a version list,
2,182,550 verdicts), Sekurova's range evaluation disagrees with OSV's lists 146 times:

- 73 are published versions plainly inside a range but missing from its list (Tomcat `7.0.11` in
  `[7.0.0, 7.0.72)`).
- 29 are the ordering cases above, which the advisories' text supports.
- 44 are versions OSV lists that the range excludes under Maven's order (Tomcat `9.0.0.M1` to `M10`
  against a range from `9.0.0-M11`). Sekurova reports them anyway, because it matches the list first.

Ordering like osv.dev instead was tried and rejected: it removed those 29 reports and added none.
