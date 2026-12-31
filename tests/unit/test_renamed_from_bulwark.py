"""The product was called Bulwark until 3.2.0. What an install or a customer made under the old name
keeps working: settings, tokens, headers, plugins, ignore files, domain checks and queued jobs."""

from __future__ import annotations

import os
import runpy
import shutil
import subprocess
from pathlib import Path

import pytest

from core import tokens
from core.dast import ownership
from core.ignore import IgnoreRules

ROOT = Path(__file__).resolve().parents[2]


def _setting(monkeypatch: pytest.MonkeyPatch, **env: str) -> str:
    """What `core` leaves in SEKUROVA_WORKDIR when it is imported with only these settings."""
    with monkeypatch.context() as m:
        m.setattr(os, "environ", env)
        runpy.run_path(str(ROOT / "core/__init__.py"))
    return env["SEKUROVA_WORKDIR"]


def test_an_old_setting_is_read_unless_the_new_one_is_set(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _setting(monkeypatch, BULWARK_WORKDIR="/old") == "/old"
    assert _setting(monkeypatch, BULWARK_WORKDIR="/old", SEKUROVA_WORKDIR="/new") == "/new"


def test_a_token_made_before_the_rename_still_passes_the_checksum() -> None:
    body = "bulwark_" + "a1" * 20
    assert tokens.verify_checksum(f"{body}_{tokens._checksum(body)}")
    assert not tokens.verify_checksum(f"{body}_zzzzzz")
    assert tokens.generate_token().raw.startswith("sekurova_")


def test_the_old_organization_header_is_still_read() -> None:
    from types import SimpleNamespace

    from api.deps import AuthContext, current_org

    def org(headers: dict[str, str], auth: AuthContext) -> str:
        return current_org(SimpleNamespace(headers=headers), auth)  # type: ignore[arg-type]

    shared = AuthContext(org_id=None, scopes=None, actor="shared-token")
    assert org({"X-Bulwark-Org": "acme"}, shared) == "acme"
    assert org({"X-Bulwark-Org": "acme", "X-Sekurova-Org": "new"}, shared) == "new"
    scoped = AuthContext(org_id="mine", scopes=frozenset(), actor="token:t")
    # Neither name moves a scoped token out of its own organization.
    assert org({"X-Bulwark-Org": "acme"}, scoped) == "mine"


def test_a_webhook_is_signed_under_both_names(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.integrations import webhooks

    sent: dict[str, str] = {}
    monkeypatch.setattr(webhooks, "_post", lambda url, body, headers, *a: sent.update(headers))
    webhooks.deliver_signed("https://example.com/h", {"a": 1}, "s3cret", now=1000)
    assert sent["X-Bulwark-Signature"] == sent["X-Sekurova-Signature"]
    assert sent["X-Bulwark-Timestamp"] == sent["X-Sekurova-Timestamp"] == "1000"


def test_plugins_registered_under_the_old_group_are_found(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.plugins import registry

    asked: list[str] = []
    monkeypatch.setattr(registry, "entry_points", lambda group: asked.append(group) or [])
    registry.discover_plugins()
    assert asked == ["sekurova.scanner_adapters", "bulwark.scanner_adapters"]


def test_the_old_ignore_file_is_read_only_when_there_is_no_new_one(tmp_path: Path) -> None:
    (tmp_path / ".bulwarkignore").write_text("old/\n")
    assert IgnoreRules.load(tmp_path / ".sekurovaignore").patterns == ["old/"]
    (tmp_path / ".sekurovaignore").write_text("new/\n")
    assert IgnoreRules.load(tmp_path / ".sekurovaignore").patterns == ["new/"]
    assert IgnoreRules.load(tmp_path / "other").patterns == []


class _Dns:
    def __init__(self, records: dict[str, list[str]]) -> None:
        self.records = records

    def resolve_txt(self, name: str) -> list[str]:
        return self.records[name]


class _Http:
    def __init__(self, pages: dict[str, str]) -> None:
        self.pages = pages

    def get_text(self, url: str) -> str:
        return self.pages[url]


def test_a_domain_verified_before_the_rename_stays_verified() -> None:
    dns = _Dns({"_bulwark-challenge.example.com": ["bulwark-site-verification=tok"]})
    assert ownership.check_dns_txt("example.com", "tok", resolver=dns).ok
    http = _Http({"https://example.com/.well-known/bulwark-verification.txt": "tok"})
    assert ownership.check_well_known("example.com", "tok", fetcher=http).ok
    # A wrong token is wrong under either name, and the error names the current record.
    wrong = ownership.check_dns_txt("example.com", "other", resolver=dns)
    assert not wrong.ok and "_sekurova-challenge" in (wrong.error or "")
    assert not ownership.check_well_known("example.com", "other", fetcher=http).ok


def test_a_job_queued_before_the_rename_still_runs() -> None:
    from core.tasks import celery_app

    assert celery_app.tasks["bulwark.run_scan"] is celery_app.tasks["sekurova.run_scan"]


def test_the_local_database_made_before_the_rename_is_still_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from core.config import _default_database

    monkeypatch.chdir(tmp_path)
    assert _default_database() == "sqlite:///sekurova.db"
    (tmp_path / "bulwark.db").touch()
    assert _default_database() == "sqlite:///bulwark.db"
    (tmp_path / "sekurova.db").touch()
    assert _default_database() == "sqlite:///sekurova.db"


def test_init_env_renames_settings_and_changes_no_value(tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir()
    shutil.copy(ROOT / "scripts/init-env.sh", tmp_path / "scripts/init-env.sh")
    env = tmp_path / ".env"
    env.write_text("POSTGRES_PASSWORD=p\nBULWARK_API_TOKEN=a=b\nBULWARK_WORKDIR=/tmp/bulwark\n")
    env.chmod(0o600)
    for _ in range(2):  # a second run changes nothing
        subprocess.run(["bash", "scripts/init-env.sh"], cwd=tmp_path, check=True)
        assert env.read_text() == (
            "POSTGRES_PASSWORD=p\nSEKUROVA_API_TOKEN=a=b\nSEKUROVA_WORKDIR=/tmp/bulwark\n"
        )
    assert env.stat().st_mode & 0o777 == 0o600 and [p.name for p in tmp_path.glob(".env*")] == [
        ".env"
    ]
