import asyncio
import unittest

from aegis.httpclient import RateLimiter


class FakeTime:
    def __init__(self):
        self.now = 100.0
        self.sleeps: list[float] = []

    def clock(self):
        return self.now

    async def sleep(self, d):
        self.sleeps.append(d)
        self.now += d


class RateLimiterTests(unittest.IsolatedAsyncioTestCase):
    async def test_requests_are_evenly_spaced(self):
        t = FakeTime()
        rl = RateLimiter(5.0, clock=t.clock, sleep=t.sleep)
        start = t.now
        delays = [await rl.acquire() for _ in range(6)]
        self.assertEqual(delays[0], 0.0)
        for d in delays[1:]:
            self.assertAlmostEqual(d, 0.2, places=6)
        self.assertAlmostEqual(t.now - start, 5 * 0.2, places=6)

    async def test_no_delay_after_idle_period(self):
        t = FakeTime()
        rl = RateLimiter(2.0, clock=t.clock, sleep=t.sleep)
        await rl.acquire()
        t.now += 10
        self.assertEqual(await rl.acquire(), 0.0)

    async def test_concurrent_callers_still_spaced(self):
        t = FakeTime()
        rl = RateLimiter(10.0, clock=t.clock, sleep=t.sleep)
        start = t.now
        await asyncio.gather(*[rl.acquire() for _ in range(5)])
        # 5 callers => 4 enforced intervals of 0.1s, regardless of interleaving
        self.assertAlmostEqual(t.now - start, 0.4, places=6)


if __name__ == "__main__":
    unittest.main()
