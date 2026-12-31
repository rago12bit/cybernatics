"""Request-rate limits on the whole API, and a brake on guessing credentials.

Two limits, both counted in Redis so that every API process (compose runs four workers, Helm may run
several replicas) sees the same numbers:

- **Requests per minute, per caller.** A caller is the credential a request carries -- its bearer
  token or session cookie, hashed, never stored -- or, for a request that carries neither, the
  client's address. Over `Settings.rate_limit_per_minute` the API answers 429 with `Retry-After`
  until the minute is out. Counting by credential, not address, keeps people behind one office NAT
  or one reverse proxy from sharing a budget.
- **Failed sign-ins per address.** Every 401 a request with a credential gets counts against the
  client's address. Past `Settings.rate_limit_auth_failures` in ten minutes, that address may still
  use any credential the API has seen succeed in the last hour, but any other credential is
  answered 429 until the ten minutes are out. Guessing at tokens stops; the people who share that
  address and are already signed in do not notice. A new session cookie counts as seen when the
  API sets it, so signing in still works from a blocked address.

Windows are fixed (this minute, these ten minutes), not sliding: a caller can land up to twice the
limit across a window boundary, which is fine for a brake on abuse.

If Redis cannot be reached the limits are not applied (fail open) and a warning is logged at most
once a minute: an outage of the limiter should not become an outage of the API. `0` turns a limit
off. Load tests that run one token flat out (k6/) need `SEKUROVA_RATE_LIMIT_PER_MINUTE=0`.

Registered inside the CORS middleware (`api.main.create_app`), so a browser can read the 429.
WebSockets and `/healthz` are not counted.
"""

from __future__ import annotations

import hashlib
import logging
import math
import threading
import time
from dataclasses import dataclass
from typing import Any, Protocol, cast

from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from api.deps import AUTHENTICATED
from core.identity.sessions import COOKIE

log = logging.getLogger("sekurova.api.rate_limit")

REQUEST_WINDOW = 60  # seconds
FAILURE_WINDOW = 600  # seconds
KNOWN_GOOD_TTL = 3600  # seconds a credential stays "seen to work"
_PREFIX = "sekurova:rl:"
_UNCOUNTED = frozenset({"/healthz"})
_now = time.time  # the clock; tests move it


@dataclass(frozen=True)
class Seen:
    """What the counters knew when a request arrived."""

    requests: int  # this caller's requests this minute, this one included
    failures: int  # this address's failed sign-ins in these ten minutes
    known_good: bool  # this credential has worked within the last hour


class Counters(Protocol):
    async def arrive(
        self, caller: str, address: str, credential: str | None, now: float
    ) -> Seen: ...

    async def failed(self, address: str, now: float) -> None: ...

    async def worked(self, credential: str) -> None: ...


def _keys(caller: str, address: str, credential: str | None, now: float) -> tuple[str, str, str]:
    minute, ten = int(now // REQUEST_WINDOW), int(now // FAILURE_WINDOW)
    return (
        f"{_PREFIX}req:{caller}:{minute}",
        f"{_PREFIX}fail:{address}:{ten}",
        f"{_PREFIX}ok:{credential or '-'}",
    )


class RedisCounters:
    """The counters every API process shares. One round trip per request, two for a failure."""

    def __init__(self, url: str) -> None:
        self._url = url
        self._client: Any = None

    def _redis(self) -> Any:
        if self._client is None:
            import redis.asyncio as aioredis

            # Short timeouts: a slow Redis must not hold up every request behind it. Through Any,
            # like api.main.RedisSubscriber: whether from_url is typed differs between releases.
            self._client = cast(Any, aioredis).from_url(
                self._url, socket_timeout=0.25, socket_connect_timeout=0.25
            )
        return self._client

    async def arrive(self, caller: str, address: str, credential: str | None, now: float) -> Seen:
        req, fail, ok = _keys(caller, address, credential, now)
        pipe = self._redis().pipeline(transaction=False)
        pipe.incr(req)
        pipe.expire(req, REQUEST_WINDOW * 2)
        pipe.get(fail)
        pipe.exists(ok)
        count, _, failures, good = await pipe.execute()
        return Seen(int(count), int(failures or 0), bool(credential) and bool(good))

    async def failed(self, address: str, now: float) -> None:
        _, fail, _ = _keys("-", address, None, now)
        pipe = self._redis().pipeline(transaction=False)
        pipe.incr(fail)
        pipe.expire(fail, FAILURE_WINDOW * 2)
        await pipe.execute()

    async def worked(self, credential: str) -> None:
        await self._redis().set(f"{_PREFIX}ok:{credential}", 1, ex=KNOWN_GOOD_TTL)


class MemoryCounters:
    """The same counters in this process only: for tests and a single-process API."""

    def __init__(self) -> None:
        self._counts: dict[str, int] = {}
        self._good: dict[str, float] = {}
        self._lock = threading.Lock()

    async def arrive(self, caller: str, address: str, credential: str | None, now: float) -> Seen:
        req, fail, ok = _keys(caller, address, credential, now)
        with self._lock:
            self._counts[req] = self._counts.get(req, 0) + 1
            good = bool(credential) and self._good.get(ok, 0.0) > now
            return Seen(self._counts[req], self._counts.get(fail, 0), good)

    async def failed(self, address: str, now: float) -> None:
        _, fail, _ = _keys("-", address, None, now)
        with self._lock:
            self._counts[fail] = self._counts.get(fail, 0) + 1

    async def worked(self, credential: str) -> None:
        with self._lock:
            self._good[f"{_PREFIX}ok:{credential}"] = _now() + KNOWN_GOOD_TTL


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:32]


def _credential(headers: Headers) -> str | None:
    """The hash of the bearer token or session cookie a request carries, if any."""
    auth = headers.get("authorization", "")
    if auth[:7].lower() == "bearer " and auth[7:].strip():
        return _digest("bearer:" + auth[7:].strip())
    for part in headers.get("cookie", "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE and value:
            return _digest("cookie:" + value)
    return None


def _new_session(message: Message) -> str | None:
    """The hash of a session cookie this response sets, if it sets one."""
    for name, value in message.get("headers", []):
        if name.lower() == b"set-cookie":
            cookie, _, _ = value.decode("latin-1").partition(";")
            key, _, val = cookie.strip().partition("=")
            if key == COOKIE and val:
                return _digest("cookie:" + val)
    return None


def _too_many(retry_after: float, detail: str) -> JSONResponse:
    seconds = max(1, math.ceil(retry_after))
    return JSONResponse(
        {"detail": f"{detail}; try again in {seconds}s"},
        status_code=429,
        headers={"Retry-After": str(seconds)},
    )


class RateLimitMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        counters: Counters,
        per_minute: int,
        auth_failures: int,
    ) -> None:
        self.app, self.counters = app, counters
        self.per_minute, self.auth_failures = per_minute, auth_failures
        self._warned_at = -math.inf

    def _warn(self, now: float) -> None:
        if now - self._warned_at >= 60:
            self._warned_at = now
            log.warning("rate limits not applied: the counter store is unreachable", exc_info=True)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] in _UNCOUNTED:
            await self.app(scope, receive, send)
            return
        now = _now()
        address = (scope.get("client") or ("unknown", 0))[0]
        credential = _credential(Headers(scope=scope))
        caller = credential or "ip:" + address
        try:
            seen = await self.counters.arrive(caller, address, credential, now)
        except Exception:  # noqa: BLE001 - fail open on any store error
            self._warn(now)
            await self.app(scope, receive, send)
            return

        if (
            self.auth_failures
            and credential
            and not seen.known_good
            and seen.failures >= self.auth_failures
        ):
            wait = FAILURE_WINDOW - now % FAILURE_WINDOW
            refusal = _too_many(wait, "too many failed sign-ins from this address")
            await refusal(scope, receive, send)
            return
        if self.per_minute and seen.requests > self.per_minute:
            wait = REQUEST_WINDOW - now % REQUEST_WINDOW
            await _too_many(wait, "too many requests")(scope, receive, send)
            return

        async def watch(message: Message) -> None:
            if message["type"] == "http.response.start":
                accepted = bool((scope.get("state") or {}).get(AUTHENTICATED))
                await self._after(message, address, credential, seen, now, accepted)
            await send(message)

        await self.app(scope, receive, watch)

    async def _after(
        self,
        message: Message,
        address: str,
        credential: str | None,
        seen: Seen,
        now: float,
        accepted: bool,
    ) -> None:
        """Count a refused credential against its address, and remember one that was accepted.
        Accepted means `require_auth` took it -- not merely a 200, which a route that needs no
        sign-in gives whatever credential comes with the request."""
        status = int(message["status"])
        try:
            if status == 401 and credential:
                await self.counters.failed(address, now)
            elif accepted and credential and not seen.known_good:
                await self.counters.worked(credential)
            if status < 400 and (issued := _new_session(message)):
                await self.counters.worked(issued)
        except Exception:  # noqa: BLE001 - fail open on any store error
            self._warn(now)
