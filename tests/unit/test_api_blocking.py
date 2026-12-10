"""Routes that block do not run on the event loop.

An `async def` route runs on the event loop, and everything in this API that touches the database,
a file, the queue or a container blocks. While such a route runs, nothing else in its process is
served: not another request, not the health check, not the live-scan sockets. The upload and import
routes were `async def` only to `await file.read()`; one of them ran a sandbox container, up to
twenty seconds. They are plain `def` now (FastAPI runs those in a worker thread), and this test
names the few routes that must be async, so a new one is a decision rather than a habit."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import inspect
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from api.deps import AppState
from api.main import create_app
from core.config import Settings
from core.persistence import repo
from core.tenancy import DEFAULT_ORG_ID
from tests.unit.test_api import AUTH, TOKEN, FakeSubscriber

#: Async because they must be: the webhooks read the body only after checking who sent it (its
#: signature is over its bytes). Their work still runs in a worker thread:
#: test_webhook_database_work_runs_off_the_event_loop. SCIM and SAML read their bodies in async
#: dependencies and are plain `def`; the verified-fix routes and `/fix` send only their Temporal
#: call back to the event loop: test_fix_agent_work_runs_off_the_event_loop.
ASYNC_ROUTES = {
    "/integrations/github/webhook",
    "/integrations/github-issues/webhook/{org_id}",
    "/integrations/jira/webhook/{org_id}/{secret}",
}


def _app(sessions: sessionmaker[Session], tmp_path: Path) -> TestClient:
    settings = Settings(
        database_url="sqlite://", redis_url="", s3_endpoint=None, s3_access_key="",
        s3_secret_key="", s3_bucket="b", api_token=TOKEN, workdir=tmp_path,
        upload_dir=tmp_path / "uploads", max_upload_bytes=10_000,
    )  # fmt: skip
    return TestClient(create_app(AppState(settings, sessions, lambda *_: None, FakeSubscriber())))


def test_only_the_routes_that_must_be_are_async(
    sessions: sessionmaker[Session], tmp_path: Path
) -> None:
    app = _app(sessions, tmp_path).app
    found = {
        r.path
        for r in app.routes  # type: ignore[attr-defined]
        if isinstance(r, APIRoute) and inspect.iscoroutinefunction(r.endpoint)
    }
    assert found == ASYNC_ROUTES


def test_an_upload_still_arrives_whole(sessions: sessionmaker[Session], tmp_path: Path) -> None:
    client = _app(sessions, tmp_path)
    body = bytes(range(256)) * 20
    r = client.post("/scans/upload", headers=AUTH, files={"archive": ("src.zip", body)})
    assert r.status_code == 202, r.text
    (stored,) = (tmp_path / "uploads").iterdir()
    assert stored.read_bytes() == body


def _on_event_loop() -> bool:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def _signed(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def test_webhook_database_work_runs_off_the_event_loop(
    sessions: sessionmaker[Session], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The webhooks stay async to read their bodies, but every database call they make runs in a
    worker thread: on the event loop it would stop every other request, the health check and the
    live-scan sockets until it finished. Records where each call ran, for each webhook."""
    settings = Settings(
        database_url="sqlite://", redis_url="", s3_endpoint=None, s3_access_key="",
        s3_secret_key="", s3_bucket="b", api_token=TOKEN, workdir=tmp_path,
        upload_dir=tmp_path / "uploads", max_upload_bytes=10_000,
        github_webhook_secret="app-secret",
    )  # fmt: skip
    client = TestClient(create_app(AppState(settings, sessions, lambda *_: None, FakeSubscriber())))
    with sessions() as s:
        repo.set_integration_settings(
            s, DEFAULT_ORG_ID, actor="test",
            github_webhook_secret="issues-secret", jira_webhook_secret="jira-secret",
        )  # fmt: skip

    where: list[tuple[str, bool]] = []
    watched = ("get_integration_settings", "get_external_link_by_external_id",
               "get_or_create_installation", "append_audit_entry")  # fmt: skip
    for name in watched:
        real = getattr(repo, name)

        def spy(*a: Any, _real: Any = real, _name: str = name, **kw: Any) -> Any:
            where.append((_name, _on_event_loop()))
            return _real(*a, **kw)

        monkeypatch.setattr(repo, name, spy)

    install = json.dumps(
        {"action": "created", "installation": {"id": 7, "account": {"login": "acme"}}}
    ).encode()
    r = client.post("/integrations/github/webhook", content=install, headers={
        "X-GitHub-Event": "installation", "X-Hub-Signature-256": _signed(install, "app-secret"),
    })  # fmt: skip
    assert r.json() == {"status": "ok"}

    issue = json.dumps({"action": "closed", "issue": {"number": 1, "state": "closed"},
                        "repository": {"full_name": "acme/app"}}).encode()  # fmt: skip
    r = client.post(f"/integrations/github-issues/webhook/{DEFAULT_ORG_ID}", content=issue, headers={
        "X-GitHub-Event": "issues", "X-Hub-Signature-256": _signed(issue, "issues-secret"),
    })  # fmt: skip
    assert r.json() == {"status": "ignored"}  # no linked ticket; the lookup still ran

    jira = json.dumps({"webhookEvent": "jira:issue_updated", "issue": {"key": "SEC-1"}}).encode()
    r = client.post(f"/integrations/jira/webhook/{DEFAULT_ORG_ID}/jira-secret", content=jira)
    assert r.json() == {"status": "ignored"}

    assert {name for name, _ in where} == set(watched)
    assert [name for name, on_loop in where if on_loop] == []


def test_fix_agent_work_runs_off_the_event_loop(
    sessions: sessionmaker[Session], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Starting, approving and rejecting a verified fix, and a `/fix` comment, read and write the
    database (and `/fix` calls GitHub) in a worker thread. Only the call to Temporal goes back to
    the event loop, which owns the Temporal client: it is awaited there, so it holds nothing up."""
    from core.fixagent import client as fixagent_client
    from core.fixagent import pr_fix
    from core.fixagent import store as fixagent_store
    from tests.unit.test_fixagent_api import _seed

    settings = Settings(
        database_url="sqlite://", redis_url="", s3_endpoint=None, s3_access_key="",
        s3_secret_key="", s3_bucket="b", api_token=TOKEN, workdir=tmp_path,
        upload_dir=tmp_path / "uploads", max_upload_bytes=10_000,
        github_webhook_secret="app-secret", github_app_id="1", github_app_private_key="unused",
    )  # fmt: skip
    client = TestClient(create_app(AppState(settings, sessions, lambda *_: None, FakeSubscriber())))
    asset_id, issue_id = _seed(sessions)
    with sessions() as s:
        repo.get_or_create_installation(s, installation_id="7", account_login="acme")

    database: list[tuple[str, bool]] = []
    for name in ("create_run", "latest_run_for_issue", "baseline_findings_for"):
        real = getattr(fixagent_store, name)

        def spy(*a: Any, _real: Any = real, _name: str = name, **kw: Any) -> Any:
            database.append((_name, _on_event_loop()))
            return _real(*a, **kw)

        monkeypatch.setattr(fixagent_store, name, spy)

    temporal: list[tuple[str, bool]] = []

    def on_loop(name: str) -> Any:
        async def call(*_: Any, **__: Any) -> None:
            temporal.append((name, _on_event_loop()))

        return call

    for name in ("start_verified_fix", "approve", "reject"):
        monkeypatch.setattr(fixagent_client, name, on_loop(name))

    url = f"/assets/{asset_id}/issues/{issue_id}/verified-fix"
    assert client.post(url, headers=AUTH, json={}).status_code == 200
    for decision in ("approve", "reject"):
        with sessions() as s:
            run = fixagent_store.latest_run_for_issue(s, issue_id, org_id=DEFAULT_ORG_ID)
            assert run is not None
            fixagent_store.update_run(s, run, status="awaiting_approval")
        r = client.post(f"{url}/{decision}", headers=AUTH)
        assert r.status_code == 200, r.text

    def handle_comment(*_: Any, run: Any, **__: Any) -> str:
        database.append(("handle_comment", _on_event_loop()))
        run(on_loop("from /fix"))
        return "previewed"

    monkeypatch.setattr(pr_fix, "handle_comment", handle_comment)
    comment = json.dumps({
        "action": "created", "installation": {"id": 7},
        "repository": {"full_name": "acme/app"},
        "issue": {"number": 3, "pull_request": {"url": "u"}},
        "comment": {"body": "/fix", "user": {"login": "ana", "type": "User"},
                    "author_association": "MEMBER"},
    }).encode()  # fmt: skip
    r = client.post("/integrations/github/webhook", content=comment, headers={
        "X-GitHub-Event": "issue_comment", "X-Hub-Signature-256": _signed(comment, "app-secret"),
    })  # fmt: skip
    assert r.json() == {"status": "previewed"}, r.text

    assert {name for name, _ in database} == {
        "create_run",
        "latest_run_for_issue",
        "baseline_findings_for",
        "handle_comment",
    }
    assert [name for name, on_loop in database if on_loop] == []
    assert temporal == [("start_verified_fix", True), ("approve", True), ("reject", True),
                        ("from /fix", True)]  # fmt: skip
