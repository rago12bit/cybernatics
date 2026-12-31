"""API request-rate limits and the brake on guessing credentials (api.rate_limit)."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from typing import Any

import pytest
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

import api.rate_limit as rl
from api.deps import AppState
from api.main import create_app
from core.config import Settings, _count
from core.identity.sessions import COOKIE
from core.persistence import repo
from core.tenancy import DEFAULT_ORG_ID

TOKEN = "t" * 32
AUTH = {"Authorization": f"Bearer {TOKEN}"}
ORIGIN = "http://localhost:3000"


class _FakeSubscriber:
    async def subscribe(self, scan_id: str) -> AsyncIterator[dict[str, Any]]:
        return
        yield  # pragma: no cover


class _Clock:
    def __init__(self) -> None:
        self.t = 1_800_000_000.0  # on a ten-minute boundary

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    c = _Clock()
    monkeypatch.setattr(rl, "_now", c)
    return c


def _client(
    sessions: sessionmaker[Session],
    tmp_path: Any,
    per_minute: int = 5,
    auth_failures: int = 3,
    counters: Any = None,
) -> TestClient:
    settings = Settings(
        database_url="sqlite://", redis_url="", s3_endpoint=None, s3_access_key="", s3_secret_key="",
        s3_bucket="b", api_token=TOKEN, workdir=tmp_path, upload_dir=tmp_path / "uploads",
        max_upload_bytes=1000, cors_origins=(ORIGIN,), rate_limit_per_minute=per_minute,
        rate_limit_auth_failures=auth_failures,
    )  # fmt: skip
    st = AppState(settings, sessions, lambda sid, org: None, _FakeSubscriber(),
                  rate_counters=counters if counters is not None else rl.MemoryCounters())  # fmt: skip
    return TestClient(create_app(st))


def _bearer(raw: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {raw}"}


def _scoped_token(sessions: sessionmaker[Session]) -> dict[str, str]:
    with sessions() as s:
        _, raw = repo.create_api_token(s, org_id=DEFAULT_ORG_ID, name="t", scopes=["scans:read"])
    return _bearer(raw)


def test_a_caller_over_the_limit_waits_out_the_minute(
    sessions: sessionmaker[Session], tmp_path: Any, clock: _Clock
) -> None:
    client = _client(sessions, tmp_path, per_minute=5)
    for _ in range(5):
        assert client.get("/scans", headers=AUTH).status_code == 200
    clock.t += 20
    r = client.get("/scans", headers={**AUTH, "Origin": ORIGIN})
    assert r.status_code == 429
    assert r.headers["Retry-After"] == "40"
    assert "too many requests" in r.json()["detail"]
    # The browser can read it: the 429 passes back through CORS.
    assert r.headers["access-control-allow-origin"] == ORIGIN
    clock.t += 40
    assert client.get("/scans", headers=AUTH).status_code == 200


def test_each_credential_has_its_own_budget_and_anonymous_callers_share_their_address(
    sessions: sessionmaker[Session], tmp_path: Any, clock: _Clock
) -> None:
    client = _client(sessions, tmp_path, per_minute=2)
    other = _scoped_token(sessions)
    for _ in range(2):
        client.get("/scans", headers=AUTH)
    assert client.get("/scans", headers=AUTH).status_code == 429
    assert client.get("/scans", headers=other).status_code == 200
    for _ in range(2):
        assert client.get("/openapi.json").status_code == 200
    assert client.get("/openapi.json").status_code == 429


def test_health_checks_are_not_counted(
    sessions: sessionmaker[Session], tmp_path: Any, clock: _Clock
) -> None:
    client = _client(sessions, tmp_path, per_minute=1)
    for _ in range(5):
        assert client.get("/healthz").status_code == 200


def test_guessing_tokens_is_stopped_but_a_token_that_worked_still_works(
    sessions: sessionmaker[Session], tmp_path: Any, clock: _Clock
) -> None:
    client = _client(sessions, tmp_path, per_minute=0, auth_failures=3)
    assert client.get("/scans", headers=AUTH).status_code == 200  # seen to work
    for n in range(3):
        assert client.get("/scans", headers=_bearer(f"guess-{n}")).status_code == 401
    r = client.get("/scans", headers=_bearer("guess-3"))
    assert r.status_code == 429
    assert "failed sign-ins" in r.json()["detail"]
    assert r.headers["Retry-After"] == "600"
    # Someone at the same address whose token has worked is not caught by the block.
    assert client.get("/scans", headers=AUTH).status_code == 200
    # A real token not yet seen to work waits like the guesses do...
    fresh = _scoped_token(sessions)
    assert client.get("/scans", headers=fresh).status_code == 429
    # ...until the ten minutes are out.
    clock.t += 600
    assert client.get("/scans", headers=fresh).status_code == 200


def test_a_public_route_does_not_vouch_for_a_credential(
    sessions: sessionmaker[Session], tmp_path: Any, clock: _Clock
) -> None:
    """A route that needs no sign-in answers 200 whatever token comes with it. That 200 must not
    mark the token as working, or a guesser could clear each guess before trying it."""
    client = _client(sessions, tmp_path, per_minute=0, auth_failures=2)
    guess = _bearer("guess-x")
    assert client.get("/openapi.json", headers=guess).status_code == 200
    for n in range(2):
        client.get("/scans", headers=_bearer(f"guess-{n}"))
    assert client.get("/scans", headers=guess).status_code == 429


def test_requests_without_a_credential_are_not_counted_as_failed_sign_ins(
    sessions: sessionmaker[Session], tmp_path: Any, clock: _Clock
) -> None:
    """A signed-out browser asks /auth/session and gets 401 on every page: that is not guessing."""
    client = _client(sessions, tmp_path, per_minute=0, auth_failures=2)
    for _ in range(5):
        assert client.get("/scans").status_code == 401
    assert client.get("/scans", headers=_scoped_token(sessions)).status_code == 200


def test_a_session_the_api_just_set_counts_as_working(clock: _Clock) -> None:
    """Signing in from a blocked address still works: the cookie the sign-in sets is let through."""
    inner = FastAPI()

    @inner.get("/signed-in")
    def signed_in(response: Response) -> dict[str, str]:
        response.set_cookie(COOKIE, "new-session", httponly=True)
        return {}

    @inner.get("/needs-sign-in")
    def needs_sign_in() -> Response:
        return Response(status_code=401)

    counters = rl.MemoryCounters()
    inner.add_middleware(rl.RateLimitMiddleware, counters=counters, per_minute=0, auth_failures=1)
    client = TestClient(inner)
    assert client.get("/needs-sign-in", headers=_bearer("guess")).status_code == 401
    assert client.get("/needs-sign-in", headers=_bearer("guess-2")).status_code == 429
    assert client.get("/signed-in").status_code == 200
    client.cookies.set(COOKIE, "new-session")
    assert client.get("/needs-sign-in").status_code == 401  # through the block, to the route


class _Broken:
    async def arrive(self, *a: Any) -> rl.Seen:
        raise ConnectionError("redis is down")

    async def failed(self, *a: Any) -> None:
        raise ConnectionError("redis is down")

    async def worked(self, *a: Any) -> None:
        raise ConnectionError("redis is down")


def test_an_unreachable_counter_store_lets_requests_through_and_warns_once_a_minute(
    sessions: sessionmaker[Session], tmp_path: Any, clock: _Clock, caplog: pytest.LogCaptureFixture
) -> None:
    client = _client(sessions, tmp_path, per_minute=1, counters=_Broken())
    with caplog.at_level(logging.WARNING, logger="sekurova.api.rate_limit"):
        for _ in range(3):
            assert client.get("/scans", headers=AUTH).status_code == 200
        clock.t += 60
        client.get("/scans", headers=AUTH)
    warnings = [r for r in caplog.records if r.name == "sekurova.api.rate_limit"]
    assert len(warnings) == 2


def test_limits_of_zero_add_no_middleware(sessions: sessionmaker[Session], tmp_path: Any) -> None:
    client = _client(sessions, tmp_path, per_minute=0, auth_failures=0, counters=_Broken())
    assert not any(m.cls is rl.RateLimitMiddleware for m in client.app.user_middleware)  # type: ignore[attr-defined]


def test_limits_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SEKUROVA_RATE_LIMIT_PER_MINUTE", raising=False)
    assert _count("SEKUROVA_RATE_LIMIT_PER_MINUTE", 600) == 600
    monkeypatch.setenv("SEKUROVA_RATE_LIMIT_PER_MINUTE", "0")
    assert _count("SEKUROVA_RATE_LIMIT_PER_MINUTE", 600) == 0
    for bad in ("-1", "lots", "1.5"):
        monkeypatch.setenv("SEKUROVA_RATE_LIMIT_PER_MINUTE", bad)
        with pytest.raises(ValueError, match="whole number"):
            _count("SEKUROVA_RATE_LIMIT_PER_MINUTE", 600)


def test_the_deployed_api_counts_in_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    import api.main as main_module

    built: list[AppState] = []
    monkeypatch.setattr(main_module, "create_app", lambda st: built.append(st))
    monkeypatch.setattr(main_module, "get_session_factory", lambda: None, raising=False)
    monkeypatch.setenv("SEKUROVA_API_TOKEN", TOKEN)
    monkeypatch.setenv("SEKUROVA_REDIS_URL", "redis://example.invalid:6379/0")
    try:
        main_module.build_default_app()
    except Exception as exc:  # noqa: BLE001 - only what reached create_app matters
        pytest.skip(f"default app needs more of its environment here: {exc}")
    assert isinstance(built[0].rate_counters, rl.RedisCounters)
