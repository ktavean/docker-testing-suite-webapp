# `services/limiter.py`

A tiny per-IP rate limiter the routers attach to as a FastAPI
`Depends(...)`. Memory only — there's no Redis, no shared state, and that's
fine because this is a single-process, single-user local app. The
limiter's job is mostly to stop accidental loops (a buggy frontend
hammering submit, a stuck SSE reconnect) rather than to defend against
hostile traffic.

## Algorithm — sliding window log

```python
def check(self, ip: str):
    now = time.time()
    cutoff = now - self.window
    # Drop expired hits before checking the count.
    self._hits[ip] = [t for t in self._hits[ip] if t > cutoff]
    if len(self._hits[ip]) >= self.max_requests:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded: max {self.max_requests} requests per {self.window}s",
        )
    self._hits[ip].append(now)
```

**The pattern.** This is the textbook **sliding window log** algorithm,
the most accurate of the common rate-limiting strategies:

1. Keep a list of timestamps per key (here: per IP).
2. On each request, evict anything older than `now - window`.
3. If the remaining count is at the limit, reject. Otherwise record
   the new timestamp and accept.

**Why sliding window log instead of the alternatives.**

- **Fixed window** (counter resets every minute): simpler but lets a
  burst of `2 × max_requests` happen across a window boundary
  (max at 0:59, max more at 1:00).
- **Token bucket**: smooths bursts but needs background tick logic
  or lazy refill computation; more code than this app needs.
- **Sliding window log**: O(n) memory per key, exact, no boundary
  artefacts. At our limits (20/60s) `n` is tiny.

The only real downside is memory growth if you have many distinct keys,
which doesn't apply here — there's exactly one IP using this app.

**Cleanup behaviour.** We evict expired timestamps on every check, not
on a background timer. This is a deliberate trade-off: the cleanup work
is proportional to recent activity (cheap), and we never need a separate
sweeper task. The cost is that an idle IP keeps its list in memory until
something prompts a `check()` — for our scale this is invisible.

**FastAPI integration.** `rate_limit` is exposed as a callable suitable
for `Depends(rate_limit)`, which lets routers add it with one line and
lets us swap the implementation (e.g. for an integration test that
disables limiting) without touching the routes.
