from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from cli.main import app
from core.ci import (
    COMMENT_MARKER,
    breaches,
    compare,
    load_renames,
    load_scan,
    markdown_comment,
)
from core.ci.compare import Scan
from core.ci.github import BOT, CommentError, upsert_comment
from core.ci.report import md
from core.correlation import fingerprint
from core.models import Category, Evidence, Finding, Location, Scoring, Severity, Taxonomy

runner = CliRunner()


def finding(
    fp: str, sev: str = "HIGH", title: str = "t", path: str = "a.py", line: int = 1, risk: int = 50
) -> dict[str, Any]:
    return {
        "id": f"id-{fp}", "fingerprint": fp, "title": title,
        "location": {"path": path, "start_line": line, "end_line": line},
        "scoring": {"normalized_severity": sev, "risk_score": risk},
        "taxonomy": {"category": "sast", "cwe": [], "owasp_top_10_2021": [], "cve": [], "aliases": []},
        "evidence": {"reported_by": ["bandit"], "agreement_count": 1, "rule_ids": {"bandit": ["B1"]}},
        "remediation": {"summary": "", "references": []}, "description": "", "package": None,
    }  # fmt: skip


def scan_of(*fs: dict[str, Any], status: str = "ok") -> Scan:
    return Scan(
        findings=list(fs),
        tool_status={"bandit": {"status": status}},
        raw_findings=len(fs),
        unique_findings=len(fs),
    )


def write(p: Path, s: Scan) -> Path:
    p.write_text(
        json.dumps(
            {
                "findings": s.findings,
                "tool_status": s.tool_status,
                "stats": {
                    "raw_findings": s.raw_findings,
                    "unique_findings": s.unique_findings,
                    "dedup_rate": 0,
                },
            }
        )
    )
    return p


# ---- compare ------------------------------------------------------------------------------------


def test_new_existing_and_fixed_are_told_apart_by_fingerprint() -> None:
    base = scan_of(finding("a"), finding("b"))
    head = scan_of(finding("b", line=99), finding("c"))  # b moved lines: still the same defect
    c = compare(head, base)
    assert [f["fingerprint"] for f in c.new] == ["c"]
    assert (c.existing, c.fixed, c.baseline_available) == (1, 1, True)
    assert c.gate_set() == c.new


def test_without_a_baseline_everything_counts() -> None:
    c = compare(scan_of(finding("a")), None)
    assert not c.baseline_available and len(c.gate_set()) == 1


def test_a_baseline_with_a_failed_scanner_is_not_trusted() -> None:
    # If the base scan lost a tool, its findings would all look "new" in the head scan.
    c = compare(scan_of(finding("a")), scan_of(status="error"))
    assert not c.baseline_available and len(c.gate_set()) == 1


def test_load_scan_validates(tmp_path: Path) -> None:
    good = write(tmp_path / "g.json", scan_of(finding("a")))
    assert len(load_scan(good).findings) == 1
    for name, text in {
        "bad.json": "nope",
        "nofind.json": "{}",
        "wrong.json": '{"findings": [1]}',
    }.items():
        (tmp_path / name).write_text(text)
        with pytest.raises(ValueError, match="not valid Sekurova scan output"):
            load_scan(tmp_path / name)


# ---- renamed files --------------------------------------------------------------------------------


def real(path: str, snippet: str = "subprocess.run(cmd, shell=True)", rule: str = "B602") -> Any:
    """A finding as `sekurova scan` writes it, with the fingerprint correlation gives it."""
    f = Finding(
        id=f"{path}-{rule}", title="t", description="", location=Location(path, 3, 3, snippet),
        taxonomy=Taxonomy(Category.SAST, cwe=("CWE-78",)),
        scoring=Scoring(normalized_severity=Severity.HIGH),
        evidence=Evidence(["bandit"], 1, {"bandit": [rule]}),
    )  # fmt: skip
    f.fingerprint = fingerprint(f)
    return f.to_dict()


def test_an_old_finding_in_a_renamed_file_is_not_new() -> None:
    base, head = scan_of(real("old/a.py")), scan_of(real("new/a.py"))
    assert len(compare(head, base).new) == 1  # without the rename it cannot be told apart
    c = compare(head, base, {"new/a.py": "old/a.py"})
    assert (c.new, c.existing, c.moved, c.fixed) == ([], 1, 1, 0)
    assert "1 existing finding(s) were already present (1 of them in renamed files)" in (
        markdown_comment(c, "high", False)
    )


def test_a_really_new_finding_in_a_renamed_file_still_counts() -> None:
    base = scan_of(real("old/a.py"), real("old/b.py", rule="B999"))
    head = scan_of(
        real("new/a.py"),
        real("new/a.py", rule="B605"),  # another rule
        real("new/a.py", snippet="os.system(a + b)"),  # the same rule on other code
        real("new/a.py", rule="B999"),  # was there before, but in a different file
        real("other/a.py"),  # the same defect copied into a file that was not renamed
    )
    c = compare(head, base, {"new/a.py": "old/a.py"})
    assert c.new == head.findings[1:]
    assert (c.moved, c.fixed) == (1, 1)


def test_a_redacted_finding_in_a_renamed_file_counts_as_new() -> None:
    # Redaction hides which secret it was, so a changed one cannot be ruled out.
    for shown in ("[secret redacted]", "key = one"):  # whatever the redacted text looks like
        before, after = real("old/a.py", "key = one"), real("new/a.py", "key = one + two")
        after["location"]["snippet"] = shown
        c = compare(scan_of(after), scan_of(before), {"new/a.py": "old/a.py"})
        assert c.new == [after]


def test_renames_are_read_from_real_git_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for who in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{who}_NAME", "t")
        monkeypatch.setenv(f"GIT_{who}_EMAIL", "t@example.com")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")  # no signing, whoever runs this
    monkeypatch.chdir(tmp_path)
    odd = "old/sp ace\n\u00e9.py"
    (tmp_path / "old").mkdir()
    for name in ("old/a.py", odd, "old/gone.py"):
        (tmp_path / name).write_text("".join(f"{name!r} line {i}\n" for i in range(20)))
    subprocess.run(["git", "init", "-q"], check=True)
    subprocess.run(["git", "add", "-A"], check=True)
    subprocess.run(["git", "commit", "-qm", "base"], check=True)
    (tmp_path / "old").rename(tmp_path / "new")
    (tmp_path / "new/gone.py").write_text("something else entirely\n")
    subprocess.run(["git", "add", "-A"], check=True)
    subprocess.run(["git", "commit", "-qm", "move"], check=True)
    diff = subprocess.run(
        ["git", "diff", "--name-status", "--diff-filter=R", "-M40%", "-z", "HEAD~1", "HEAD"],
        check=True,
        capture_output=True,
    )
    out = tmp_path / "renames"
    out.write_bytes(diff.stdout)
    assert load_renames(out) == {"new/a.py": "old/a.py", odd.replace("old/", "new/"): odd}

    base = write(tmp_path / "base.json", scan_of(real("old/a.py")))
    moved = write(tmp_path / "head.json", scan_of(real("new/a.py")))
    args = ["ci", "compare", "--base", str(base), "--fail-on", "high", "--head"]
    assert runner.invoke(app, [*args, str(moved)]).exit_code == 1
    assert runner.invoke(app, [*args, str(moved), "--renames", str(out)]).exit_code == 0
    added = write(tmp_path / "head2.json", scan_of(real("new/a.py"), real("new/a.py", rule="B605")))
    assert runner.invoke(app, [*args, str(added), "--renames", str(out)]).exit_code == 1


def test_an_unreadable_rename_list_is_an_error_not_a_pass(tmp_path: Path) -> None:
    out = tmp_path / "renames"
    for bad in (b"R100\0old.py\0", b"M\0a\0b\0", b"R100\0old.py\0new.py"):
        out.write_bytes(bad)
        with pytest.raises(ValueError, match="is not `git diff"):
            load_renames(out)
    out.write_bytes(b"")
    assert load_renames(out) == {}


# ---- gate ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fail_on,expected", [("none", 0), ("low", 5), ("medium", 4), ("high", 3), ("critical", 1)]
)
def test_threshold_counts(fail_on: str, expected: int) -> None:
    fs = [finding(s, sev=s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")] + [
        finding("i", sev="HIGH")
    ]
    fs[-1]["scoring"]["normalized_severity"] = "HIGH"
    assert (
        len(breaches(fs, fail_on))
        == {"none": 0, "low": 5, "medium": 4, "high": 3, "critical": 1}[fail_on]
        == expected
    )


def test_info_never_trips_a_threshold_and_bad_names_are_rejected() -> None:
    assert breaches([finding("x", sev="INFO")], "low") == []
    with pytest.raises(ValueError):
        breaches([], "severe")


# ---- comment text -------------------------------------------------------------------------------


def test_comment_lists_new_findings_ranked_with_counts() -> None:
    c = compare(
        scan_of(finding("a", risk=10), finding("b", sev="CRITICAL", risk=90, title="Worse")),
        scan_of(),
    )
    body = markdown_comment(c, "high", True)
    assert body.startswith(COMMENT_MARKER)
    assert "**2 new findings introduced by this change** (1 critical, 1 high)" in body
    assert body.index("Worse") < body.index("| 10 |")
    assert "**Failing.**" in body


def test_comment_says_when_nothing_is_new_and_when_no_baseline() -> None:
    assert "No new findings introduced" in markdown_comment(
        compare(scan_of(finding("a")), scan_of(finding("a"))), "high", False
    )
    assert "No base commit to compare with" in markdown_comment(
        compare(scan_of(finding("a")), None), "none", False
    )
    incomplete_base = compare(scan_of(finding("a")), scan_of(finding("a"), status="timeout"))
    assert "could not be scanned cleanly" in markdown_comment(incomplete_base, "none", False)


def test_comment_warns_about_incomplete_scanners() -> None:
    assert "did not complete" in markdown_comment(
        compare(scan_of(finding("a"), status="timeout"), None), "none", False
    )


def test_comment_says_why_each_scanner_did_not_complete() -> None:
    scan = scan_of(finding("a"))
    scan.tool_status = {
        "semgrep": {"status": "timeout"},
        "gitleaks": {"status": "error", "error": "exit 2:\n<b>bad</b> @someone [x](http://e)"},
        "bandit": {"status": "ok"},
    }
    body = markdown_comment(compare(scan, None), "none", False)
    line = next(ln for ln in body.splitlines() if "did not complete" in ln)
    assert "semgrep (timeout)" in line and "gitleaks (error: exit 2:" in line
    assert "bandit" not in line
    assert "<b>" not in line and "](http" not in line and "@someone" not in line  # escaped


def test_comment_caps_the_list_and_total_size() -> None:
    many = [finding(str(i), title="x" * 500) for i in range(300)]
    body = markdown_comment(compare(scan_of(*many), scan_of()), "none", False)
    assert "…and 280 more" in body and len(body) < 60_100
    assert body.count("\n| ") <= 22


def test_untrusted_text_cannot_inject_markdown_links_mentions_or_html() -> None:
    evil = finding(
        "e",
        title="[pwn](https://evil) @octocat <img src=x onerror=1> **b** ![i](https://t/x)\nnew line",
        path="a`|b\n.py",
    )
    body = markdown_comment(compare(scan_of(evil), scan_of()), "none", False)
    row = next(ln for ln in body.splitlines() if ln.startswith("| HIGH"))
    assert "[pwn](" not in row.replace("\\[pwn\\]\\(", "")
    assert "@octocat" not in row and "@​octocat" in row
    assert not re.search(
        r"(?<!\\)[<>\[\]()!*]", row.split("|")[2]
    )  # every markup character is escaped
    assert row.count("|") == 5  # the path could not add table cells
    assert "\n" not in row


def test_md_strips_control_and_bidi_characters() -> None:
    assert md("a\u202eb\x00c") == "abc"


def test_run_url_is_only_linked_when_https() -> None:
    c = compare(scan_of(finding("a")), None)
    assert "[Workflow run](https://github.com/o/r/actions/runs/1)" in markdown_comment(
        c, "none", False, "https://github.com/o/r/actions/runs/1"
    )
    assert "Workflow run" not in markdown_comment(c, "none", False, "javascript:alert(1)")


# ---- posting the comment ------------------------------------------------------------------------


class Fake:
    def __init__(
        self, comments: list[dict[str, Any]], status: int = 200, write_status: int = 201
    ) -> None:
        self.comments, self.status, self.write_status, self.calls = (
            comments,
            status,
            write_status,
            [],
        )

    def __call__(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> tuple[int, Any]:
        self.calls.append((method, url, headers, body))
        if method == "GET":
            return self.status, self.comments
        return self.write_status, {}


BODY = f"{COMMENT_MARKER}\nhello"


def test_creates_the_comment_when_none_exists() -> None:
    t = Fake([{"id": 1, "body": "unrelated", "user": {"login": "someone"}}])
    assert upsert_comment("o/r", 7, BODY, "tok", transport=t) == "created"
    method, url, headers, body = t.calls[-1]
    assert (method, url) == ("POST", "https://api.github.com/repos/o/r/issues/7/comments")
    assert headers["Authorization"] == "Bearer tok" and json.loads(body or b"")["body"] == BODY


def test_updates_only_the_bots_own_comment_not_a_users_quote_of_the_marker() -> None:
    t = Fake(
        [
            {"id": 5, "body": BODY, "user": {"login": "attacker"}},
            {"id": 9, "body": BODY, "user": {"login": BOT}},
        ],
        write_status=200,
    )
    assert upsert_comment("o/r", 7, BODY, "tok", transport=t) == "updated"
    assert t.calls[-1][:2] == ("PATCH", "https://api.github.com/repos/o/r/issues/comments/9")


def test_a_spoofed_marker_alone_creates_a_new_comment() -> None:
    t = Fake([{"id": 5, "body": BODY, "user": {"login": "attacker"}}])
    assert upsert_comment("o/r", 7, BODY, "tok", transport=t) == "created"


@pytest.mark.parametrize(
    "kw",
    [
        {"repo": "no-slash"},
        {"repo": "o/r/../x"},
        {"repo": "o/r; rm"},
        {"api_url": "http://api.github.com"},
        {"pr_number": 0},
        {"token": ""},
        {"body": "no marker"},
    ],
)
def test_bad_inputs_are_refused_before_any_request(kw: dict[str, Any]) -> None:
    args = {"repo": "o/r", "pr_number": 7, "body": BODY, "token": "t", **kw}
    t = Fake([])
    with pytest.raises(CommentError):
        upsert_comment(
            args["repo"],
            args["pr_number"],
            args["body"],
            args["token"],
            **({"api_url": kw["api_url"]} if "api_url" in kw else {}),
            transport=t,
        )
    assert t.calls == []


def test_forbidden_listing_and_failed_write_are_reported() -> None:
    with pytest.raises(CommentError, match="fork"):
        upsert_comment("o/r", 7, BODY, "t", transport=Fake([], status=403))
    with pytest.raises(CommentError, match="HTTP 422"):
        upsert_comment("o/r", 7, BODY, "t", transport=Fake([], write_status=422))


# ---- CLI ----------------------------------------------------------------------------------------


def test_cli_compare_gates_on_new_findings_only(tmp_path: Path) -> None:
    base = write(tmp_path / "base.json", scan_of(finding("old", sev="CRITICAL")))
    head = write(
        tmp_path / "head.json", scan_of(finding("old", sev="CRITICAL"), finding("n", sev="LOW"))
    )
    r = runner.invoke(
        app, ["ci", "compare", "--head", str(head), "--base", str(base), "--fail-on", "high"]
    )
    assert r.exit_code == 0, r.output  # the existing critical is not this change's fault
    assert "1 new finding(s); 0 at or above 'high'" in r.output
    head2 = write(tmp_path / "head2.json", scan_of(finding("old"), finding("n2", sev="HIGH")))
    r = runner.invoke(
        app, ["ci", "compare", "--head", str(head2), "--base", str(base), "--fail-on", "high"]
    )
    assert r.exit_code == 1 and "failing the check" in r.output


def test_cli_without_a_base_gates_on_everything(tmp_path: Path) -> None:
    head = write(tmp_path / "h.json", scan_of(finding("x", sev="HIGH")))
    assert (
        runner.invoke(app, ["ci", "compare", "--head", str(head), "--fail-on", "high"]).exit_code
        == 1
    )
    assert (
        runner.invoke(app, ["ci", "compare", "--head", str(head), "--fail-on", "none"]).exit_code
        == 0
    )


_NEEDS_OPA = pytest.mark.skipif(not shutil.which("opa"), reason="opa not available")


@_NEEDS_OPA
def test_cli_compare_fails_on_a_policy_violation_even_under_the_severity_threshold(
    tmp_path: Path,
) -> None:
    """A policy (plan §20.4) can fail the check for a reason severity alone never would -- here, a
    LOW-severity secret, which `--fail-on critical` would otherwise pass clean."""
    f = finding("s1", sev="LOW")
    f["taxonomy"]["category"] = "secrets"
    head = write(tmp_path / "h.json", scan_of(f))
    policy = tmp_path / "gate.rego"
    policy.write_text(
        'package gate.pull_request\n\ndeny contains msg if {\n\tsome issue in input.new_issues\n\tissue.category == "secrets"\n\tmsg := sprintf("%s is a secret", [issue.id])\n}\n'
    )
    comment_out = tmp_path / "comment.md"
    r = runner.invoke(
        app,
        [
            "ci", "compare", "--head", str(head), "--fail-on", "critical",
            "--policy", str(policy), "--comment-out", str(comment_out),
        ],
    )  # fmt: skip
    assert r.exit_code == 1, r.output
    assert "1 policy violation(s)" in r.output
    assert "is a secret" in comment_out.read_text()


@_NEEDS_OPA
def test_cli_compare_passes_when_the_policy_denies_nothing(tmp_path: Path) -> None:
    head = write(tmp_path / "h.json", scan_of(finding("x", sev="LOW")))
    policy = tmp_path / "gate.rego"
    policy.write_text(
        'package gate.pull_request\n\ndeny contains msg if {\n\tfalse\n\tmsg := ""\n}\n'
    )
    r = runner.invoke(
        app, ["ci", "compare", "--head", str(head), "--fail-on", "none", "--policy", str(policy)]
    )
    assert r.exit_code == 0, r.output


@_NEEDS_OPA
def test_cli_compare_exits_2_on_a_syntactically_invalid_policy(tmp_path: Path) -> None:
    head = write(tmp_path / "h.json", scan_of(finding("x")))
    policy = tmp_path / "bad.rego"
    policy.write_text("package gate.pull_request\ndeny contains msg if {\n  msg :=\n")
    r = runner.invoke(app, ["ci", "compare", "--head", str(head), "--policy", str(policy)])
    assert r.exit_code == 2
    assert "policy evaluation failed" in r.output.lower()


@_NEEDS_OPA
def test_cli_compare_sbom_enriches_license_for_policy_evaluation(tmp_path: Path) -> None:
    """plan §20.5: --sbom joins a package's real license onto a finding before policy evaluation,
    so a policy testing issue.license has something to match -- without it the field is simply
    absent, as `core.policy.input`'s own docstring says."""
    f = finding("p1", sev="LOW")
    f["package"] = {"ecosystem": "npm", "name": "once", "version": "1.4.0"}
    head = write(tmp_path / "h.json", scan_of(f))
    sbom = tmp_path / "sbom.json"
    sbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "bom-ref": "a",
                        "name": "once",
                        "version": "1.4.0",
                        "purl": "pkg:npm/once@1.4.0",
                        "licenses": [{"license": {"id": "ISC"}}],
                    }
                ],
            }
        )
    )
    policy = tmp_path / "gate.rego"
    policy.write_text(
        'package gate.pull_request\n\ndeny contains msg if {\n\tsome issue in input.new_issues\n\tissue.license == "ISC"\n\tmsg := sprintf("%s uses ISC", [issue.id])\n}\n'
    )
    comment_out = tmp_path / "comment.md"
    r = runner.invoke(
        app,
        [
            "ci", "compare", "--head", str(head), "--fail-on", "none",
            "--policy", str(policy), "--sbom", str(sbom), "--comment-out", str(comment_out),
        ],
    )  # fmt: skip
    assert r.exit_code == 1, r.output
    assert "uses ISC" in comment_out.read_text()


@_NEEDS_OPA
def test_cli_compare_without_sbom_the_policy_sees_no_license_at_all(tmp_path: Path) -> None:
    f = finding("p1", sev="LOW")
    f["package"] = {"ecosystem": "npm", "name": "once", "version": "1.4.0"}
    head = write(tmp_path / "h.json", scan_of(f))
    policy = tmp_path / "gate.rego"
    policy.write_text(
        'package gate.pull_request\n\ndeny contains msg if {\n\tsome issue in input.new_issues\n\tissue.license == "ISC"\n\tmsg := sprintf("%s uses ISC", [issue.id])\n}\n'
    )
    r = runner.invoke(
        app, ["ci", "compare", "--head", str(head), "--fail-on", "none", "--policy", str(policy)]
    )
    assert r.exit_code == 0, r.output


def test_cli_compare_sbom_without_policy_is_a_harmless_no_op(tmp_path: Path) -> None:
    head = write(tmp_path / "h.json", scan_of(finding("p1", sev="LOW")))
    r = runner.invoke(
        app, ["ci", "compare", "--head", str(head), "--fail-on", "none", "--sbom", "/nonexistent"]
    )
    assert r.exit_code == 0, r.output  # --sbom is only read when --policy is also given


def test_cli_writes_sarif_comment_summary_and_outputs(tmp_path: Path) -> None:
    head = write(tmp_path / "h.json", scan_of(finding("x")))
    out = {k: tmp_path / k for k in ("s.sarif", "c.md", "sum.md", "gh.out")}
    (tmp_path / "sum.md").write_text("earlier\n")
    r = runner.invoke(app, ["ci", "compare", "--head", str(head), "--sarif-out", str(out["s.sarif"]), "--comment-out", str(out["c.md"]),
                            "--summary-out", str(out["sum.md"]), "--github-output", str(out["gh.out"]), "--label", "repo"])  # fmt: skip
    assert r.exit_code == 0, r.output
    sarif = json.loads(out["s.sarif"].read_text())
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 1
    assert out["c.md"].read_text().startswith(COMMENT_MARKER)
    assert (
        out["sum.md"].read_text().startswith("earlier\n")
        and COMMENT_MARKER in out["sum.md"].read_text()
    )
    assert out["gh.out"].read_text().splitlines() == [
        "new-findings=1",
        "total-findings=1",
        "failed=false",
        "baseline=false",
    ]


def test_cli_rejects_bad_input_with_exit_2(tmp_path: Path) -> None:
    bad = tmp_path / "b.json"
    bad.write_text("nope")
    r = runner.invoke(app, ["ci", "compare", "--head", str(bad)])
    assert r.exit_code == 2 and "not valid Sekurova scan output" in r.output
    ok = write(tmp_path / "ok.json", scan_of())
    assert (
        runner.invoke(app, ["ci", "compare", "--head", str(ok), "--fail-on", "severe"]).exit_code
        == 2
    )


def test_cli_missing_base_file_is_treated_as_no_baseline(tmp_path: Path) -> None:
    head = write(tmp_path / "h.json", scan_of(finding("x")))
    r = runner.invoke(
        app, ["ci", "compare", "--head", str(head), "--base", str(tmp_path / "none.json")]
    )
    assert r.exit_code == 0 and "1 total finding(s)" in r.output


def test_cli_comment_warns_instead_of_failing_unless_strict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = tmp_path / "c.md"
    body.write_text(BODY)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    args = ["ci", "comment", "--body", str(body), "--repo", "o/r", "--pr", "1"]
    r = runner.invoke(app, args)
    assert r.exit_code == 0 and "comment not posted" in r.output
    assert runner.invoke(app, [*args, "--strict"]).exit_code == 1
