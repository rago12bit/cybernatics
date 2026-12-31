"""The API's rate-limit counters in a real Redis (api.rate_limit.RedisCounters).

The unit tests (tests/unit/test_rate_limit.py) run the limiter on in-memory counters; this runs the
same counters against Redis, as two API processes would, sharing one count. Needs
SEKUROVA_TEST_REDIS_URL -- set by .github/workflows/ci.yml's tenancy-rls job, or locally with
`docker compose up -d redis` and `SEKUROVA_TEST_REDIS_URL=redis://localhost:6379/15`.
"""

from __future__ import annotations

import asyncio
import os
import uuid

import pytest

from api.rate_limit import FAILURE_WINDOW, KNOWN_GOOD_TTL, REQUEST_WINDOW, RedisCounters

URL = os.environ.get("SEKUROVA_TEST_REDIS_URL", "")

pytestmark = pytest.mark.skipif(not URL, reason="SEKUROVA_TEST_REDIS_URL not set")


def test_two_processes_share_one_count_and_the_keys_expire() -> None:
    async def run() -> None:
        one, two = RedisCounters(URL), RedisCounters(URL)  # as two API workers would
        caller, address, cred = (uuid.uuid4().hex for _ in range(3))
        now = 1_800_000_000.0

        first = await one.arrive(caller, address, cred, now)
        second = await two.arrive(caller, address, cred, now + 1)
        assert (first.requests, second.requests) == (1, 2)
        assert not second.known_good and second.failures == 0
        # The next minute starts over.
        assert (await one.arrive(caller, address, cred, now + REQUEST_WINDOW)).requests == 1

        await one.failed(address, now)
        await two.failed(address, now)
        assert (await one.arrive(caller, address, cred, now)).failures == 2
        assert (await one.arrive(caller, address, cred, now + FAILURE_WINDOW)).failures == 0

        await two.worked(cred)
        assert (await one.arrive(caller, address, cred, now)).known_good
        # No credential is never known good, even if some request marked "-" by mistake.
        assert not (await one.arrive(caller, address, None, now)).known_good

        r = one._redis()
        minute = int(now // REQUEST_WINDOW)
        assert 0 < await r.ttl(f"sekurova:rl:req:{caller}:{minute}") <= REQUEST_WINDOW * 2
        ten = int(now // FAILURE_WINDOW)
        assert 0 < await r.ttl(f"sekurova:rl:fail:{address}:{ten}") <= FAILURE_WINDOW * 2
        assert 0 < await r.ttl(f"sekurova:rl:ok:{cred}") <= KNOWN_GOOD_TTL
        await one._redis().aclose()
        await two._redis().aclose()

    asyncio.run(run())
