import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

import pytest

from core.sandbox.docker_runtime import build_docker_argv
from core.scan import ADAPTERS, scan

FIXTURE = Path(__file__).parent.parent / "fixtures" / "vuln-py"


def _docker_ready() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def _assert_all_ok(tool_status: dict[str, dict[str, Any]], *tools: str) -> None:
    """`{t: v["status"] for t, v in ...} == {...}` (the previous shape of this assertion) drops
    `error` -- the real container stderr `core/scan.py`'s `_execute_tool` already captured -- before
    the comparison, so a CI-only "trivy: error" failure had no way to say *why* short of a second
    person reading this file's diff by hand. This is the one thing that class of failure is
    missing, not a fix for it: these Docker-sandboxed tests are real infrastructure (see
    `docs/v2-week34-verification.md` and `docs/v2-week35-verification.md` for two prior,
    unreproduced-locally occurrences), reproducible only on a CI runner's actual resource
    constraints, not something to paper over here."""
    statuses = {t: tool_status[t]["status"] for t in tools}
    bad = {
        t: tool_status[t].get("error", "(no error detail)") for t in tools if statuses[t] != "ok"
    }
    assert not bad, f"tool(s) not ok: {bad}"


#: Real, CI-only infrastructure flakiness (see `_assert_all_ok`'s docstring), not a code path:
#: retrying still fails a genuine regression, since the code doesn't change between attempts.
_flaky = pytest.mark.flaky(reruns=2, reruns_delay=3)


@_flaky
@pytest.mark.skipif(not _docker_ready(), reason="docker not available")
def test_bandit_end_to_end() -> None:
    r = scan(FIXTURE, ["bandit"])
    _assert_all_ok(r.tool_status, "bandit")
    assert {x for f in r.findings for x in f.evidence.rule_ids.get("bandit", [])} >= {
        "B608",
        "B602",
    }


@_flaky
@pytest.mark.skipif(not _docker_ready(), reason="docker not available")
def test_opengrep_end_to_end() -> None:
    """Hosted mode's Semgrep replacement (ADR-0038), through the real sandboxed container --
    docker/opengrep/'s own `HOME=/scratch TMPDIR=/scratch` matters here specifically: Opengrep's
    binary self-extracts a child executable and execs it from there, which fails against the
    sandbox's shared, `noexec` /tmp every other adapter gets (confirmed live while building this
    adapter -- "couldn't launch child (exec): Permission denied")."""
    r = scan(FIXTURE, ["opengrep"])
    _assert_all_ok(r.tool_status, "opengrep")
    rule_ids = {x for f in r.findings for x in f.evidence.rule_ids.get("opengrep", [])}
    assert rule_ids >= {"rules.bulwark-py-subprocess-shell-true", "rules.bulwark-py-weak-hash"}


@_flaky
@pytest.mark.skipif(not _docker_ready(), reason="docker not available")
def test_all_tools_end_to_end_and_secret_never_leaks() -> None:
    r = scan(FIXTURE, ["bandit", "semgrep", "gitleaks"])
    _assert_all_ok(r.tool_status, "bandit", "semgrep", "gitleaks")
    reporters = {t for f in r.findings for t in f.evidence.reported_by}
    assert reporters == {"bandit", "semgrep", "gitleaks"}
    assert "8f3b9c1d7e2a4f6b" not in str([f.to_dict() for f in r.findings])


DEPS = Path(__file__).parent.parent / "fixtures" / "vuln-deps"


@_flaky
@pytest.mark.skipif(not _docker_ready(), reason="docker not available")
def test_sca_iac_and_container_tools_end_to_end() -> None:
    r = scan(DEPS, ["trivy", "osv-scanner"])
    _assert_all_ok(r.tool_status, "trivy", "osv-scanner")
    cats = {f.taxonomy.category.value for f in r.findings}
    assert {"sca", "iac", "container"} <= cats
    lodash = {
        t
        for f in r.findings
        if f.package and f.package.name == "lodash" and "CVE-2018-16487" in f.taxonomy.cve
        for t in f.evidence.reported_by
    }
    assert lodash == {"trivy", "osv-scanner"}  # both tools independently found it


@pytest.mark.skipif(not _docker_ready(), reason="docker not available")
def test_sandbox_has_no_network_and_readonly_rootfs(tmp_path: Path) -> None:
    """A shell run with the exact flags the runner gives every scanner (`build_docker_argv`), not
    flags written here, so dropping one there fails this. Each attempt must fail for the reason
    being tested: "Network is unreachable", and "Read-only file system" in the scanner's own home
    directory, which it could otherwise write. (Until 2026-10-14 this wrote its own flags and only
    checked for a failure: `/etc` refuses user 10001 with "Permission denied" whatever the flags,
    and a container that cannot start fails too.)"""
    argv = build_docker_argv(
        ADAPTERS["bandit"], FIXTURE, tmp_path, f"sekurova-t-{uuid.uuid4().hex[:8]}"
    )
    image = argv.index(ADAPTERS["bandit"].spec.image)

    def sh(cmd: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([*argv[:image], "--entrypoint", "sh", argv[image], "-c", cmd],
                              capture_output=True, text=True)  # fmt: skip

    net = sh("python -c \"import urllib.request as u; u.urlopen('http://1.1.1.1', timeout=3)\"")
    assert net.returncode != 0 and "Network is unreachable" in net.stderr, net.stderr
    disk = sh('touch "$HOME/pwned"')
    assert disk.returncode != 0 and "Read-only file system" in disk.stderr, disk.stderr
    assert sh("touch /tmp/scratch").returncode == 0  # the one writable place, its tmpfs, still is
