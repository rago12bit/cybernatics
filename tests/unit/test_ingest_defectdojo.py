"""Ported parsers against DefectDojo's own sample reports and its tests' expected results
(plan §59 Week 57, §60). The fixtures and expectations are vendored by scripts/sync-dd-fixtures.py
(BSD-3-Clause, see tests/golden/ingest/defectdojo/LICENSE); `ddview` explains how our output is
regrouped so the comparison is like for like.

Every difference between a parser here and DefectDojo's is either in `DIFFERENCES` with the reason,
or a failure. None is silent.
"""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from core.imports.parsers import get_parser, run_parser_on_bytes
from tests.unit import ddview

TOOLS = [
    "zap", "nuclei", "burp", "nessus", "openvas", "grype", "trivy", "snyk", "checkov", "gitlab",
]  # fmt: skip

# (tool, file, test, finding index, field) -> why ours differs from what DefectDojo's test asserts.
# Reviewed one by one; each is a deliberate decision, not a miss.
DIFFERENCES: dict[tuple[str, str, str, str, str], str] = {
    (
        "gitlab",
        "gitlab_dast--gitlab_dast_many_vul_v14.json",
        "test_parse_file_with_multiple_vuln_has_multiple_findings_v14",
        "count",
        "findings",
    ): (
        "the same check on the same URL with a different HTTP method (`GET` and `DELETE` of "
        "/v1/tree/10) is two DefectDojo findings and one Issue here: a DAST finding's place is host "
        "and route, not method (ADR-0041)"
    ),
    (
        "gitlab",
        "gitlab_dast--gitlab_dast_many_vul_v15.json",
        "test_parse_file_with_multiple_vuln_has_multiple_findings_v15",
        "count",
        "findings",
    ): ("as above"),
    (
        "gitlab",
        "gitlab_sast--gl-sast-report-many-vuln_v14.json",
        "test_parse_file_with_multiple_vuln_has_multiple_findings_v14",
        "count",
        "findings",
    ): (
        "DefectDojo folds findings that share GitLab's own fingerprint (same file, same text, any "
        "line) into one -- 219 of 467 here; Sekurova keeps each line as its own finding, as it does "
        "for every SAST tool (an Issue is a place)"
    ),
    (
        "gitlab",
        "gitlab_sast--gl-sast-report-many-vuln_v15.json",
        "test_parse_file_with_multiple_vuln_has_multiple_findings_v15",
        "count",
        "findings",
    ): ("as above"),
    (
        "gitlab",
        "gitlab_dast--gitlab_dast_one_vul_v14.json",
        "test_parse_file_with_one_vuln_has_one_finding_v14",
        "0",
        "title",
    ): (
        "DefectDojo titles a GitLab DAST finding with its UUID; the title here is the check's name "
        'from its first identifier ("PII Disclosure")'
    ),
    (
        "gitlab",
        "gitlab_dast--gitlab_dast_one_vul_v15.json",
        "test_parse_file_with_one_vuln_has_one_finding_v15",
        "0",
        "title",
    ): ("as above: the check's name, not the UUID"),
    (
        "gitlab",
        "gitlab_sast--gl-sast-report_issue4344_v14.json",
        "test_parse_file_issue4336_v14",
        "0",
        "title",
    ): (
        "a severity GitLab did not give is written `[Unknown severity]` here; DefectDojo writes the "
        "Python `None` (`[None severity]`)"
    ),
    (
        "gitlab",
        "gitlab_sast--gl-sast-report_issue4344_v15.json",
        "test_parse_file_issue4336_v15",
        "0",
        "title",
    ): ("as above"),
    ("trivy", "license_scheme.json", "test_license_scheme", "count", "findings"): (
        "DefectDojo makes a finding of every licence Trivy reports (19 here); a licence is not a "
        "vulnerability, so Sekurova imports none and the import says how many it left out"
    ),
    (
        "grype",
        "same_cve_different_paths.json",
        "test_detailed_mode_separates_same_cve_different_paths",
        "count",
        "findings",
    ): (
        "DefectDojo's non-default mode keeps one vulnerability in one package at two paths as two "
        "findings; Sekurova's Issue is package, version and vulnerability, so they are one Issue "
        "(each path still has its own finding and location)"
    ),
    ("nessus", "nessus_new.csv", "test_parse_nessus_new", "0", "title"): (
        "DefectDojo titles every finding in a Tenable.io export with the ASSET's name (its "
        "title lookup falls through to `asset.name` because the export has no `Name` column); the "
        "finding's name is `definition.name`, which is what is used here"
    ),
    ("openvas", "report_detail_v2.csv", "test_openvas_parser_csv_detail", "0", "cvssv3_score"): (
        "this CSV has a CVSS score and no vector, so the version is unknown; DefectDojo records "
        "the score as v3 anyway, Sekurova leaves cvss_v3_1 empty rather than guess"
    ),
}


# Valid reports with nothing in them that says which tool wrote them: they import only when the
# parser is named (and tests/unit/test_ingest_dast.py skips them for detection).
UNRECOGNISABLE: set[tuple[str, str]] = {("gitlab", "gitlab_dast--gitlab_dast_zero_vul.json")}

# Files DefectDojo parses that this parser deliberately refuses, with why.
EXPECTED_ERRORS: dict[tuple[str, str], str] = {
    ("snyk", "snykcode_issue_9270.json"): "Snyk Code writes SARIF; upload it with the sarif parser",
    ("gitlab", "gitlab_dast--empty_with_error.json"): "a truncated file (it says so: `with_error`)",
}


def _cases() -> list[Any]:
    cases = []
    for tool in TOOLS:
        m = ddview.manifest(tool)
        for name, info in sorted(m["files"].items()):
            marks = (
                [] if info["vendored"] else [pytest.mark.skip(reason="over the vendoring limit")]
            )
            cases.append(pytest.param(tool, name, info, id=f"{tool}/{name}", marks=marks))
    return cases


@pytest.mark.parametrize("tool,name,info", _cases())
def test_matches_defectdojo(tool: str, name: str, info: dict[str, Any]) -> None:
    data = (ddview.GOLDEN / tool / name).read_bytes()
    assert hashlib.sha256(data).hexdigest() == info["sha256"], "fixture changed since vendoring"

    parser = get_parser(tool)
    result = run_parser_on_bytes(parser, data)
    if (tool, name) in EXPECTED_ERRORS:
        assert result.error, f"{name}: expected a refusal ({EXPECTED_ERRORS[(tool, name)]})"
        return
    assert result.error is None, f"{name}: {result.error}"
    # An empty file and a bare `null` are not recognisable as anything; they import only when the
    # parser is named.
    assert (
        parser.sniff(data[:65536]) > 0
        or data.strip() in (b"", b"null")
        or (tool, name) in UNRECOGNISABLE
    ), "sniff() does not recognise its own sample"

    groups = ddview.GROUPERS[tool](result.findings, name)
    for exp in info["expect"]:
        where = f"{tool}/{name}::{exp['test']}"
        if "count" in exp:
            reason = DIFFERENCES.get((tool, name, exp["test"], "count", "findings"))
            if reason:
                assert len(groups) != exp["count"], f"{where}: no longer differs"
                continue  # the per-finding expectations index DefectDojo's list, not ours
            else:
                assert len(groups) == exp["count"], f"{where}: findings"
        for index, fields in exp.get("findings", {}).items():
            got = ddview.view(tool, groups[int(index)])
            for field, want in fields.items():
                if field not in got:
                    continue  # a DefectDojo-only field; see ddview.SKIPPED_FIELDS
                want = 0 if (field == "cwe" and want is None) else want
                if field == "cwe" and isinstance(want, str):
                    want = int(
                        want.upper().removeprefix("CWE-")
                    )  # DefectDojo's tests use all three
                if field == "cvssv3_score" and isinstance(want, str):
                    want = float(want)  # DefectDojo keeps some scores as strings
                reason = DIFFERENCES.get((tool, name, exp["test"], index, field))
                if reason:
                    assert got[field] != want, f"{where}[{index}].{field}: no longer differs"
                    continue
                assert got[field] == want, f"{where}[{index}].{field}"
