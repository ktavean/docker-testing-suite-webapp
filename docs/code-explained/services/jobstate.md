# `services/jobstate.py`

The in-process job ledger. Every scan, regardless of kind, becomes a
`Job` dataclass stored by UUID in a `JobRegistry` singleton. The
registry holds three things: the active jobs dict, an `asyncio.Queue`
that the worker pulls from, and an `asyncio.Semaphore` that caps
concurrent execution at 2. The `Job` itself carries everything the
worker needs to do its work (kind, label, files, scanner toggles) plus
everything the SSE endpoint needs to stream events (a per-job
`events_q`) plus everything the finish event needs to ship back to the
frontend (final verdict, per-tool counts, error info). There's no
database — when the API process restarts, every in-flight job is gone
and every completed one was already sent back to the client via the
SSE finish event, where the frontend persists it to localStorage. This
is the architectural inversion that lets the backend stay stateless:
the source of truth for scan history is the user's browser, not the
server.

## No notable algorithm

This file is structural — dataclasses and a tiny registry — without
any algorithmic content. Two design decisions are worth understanding.

**Singleton via module-level state.** The registry is initialised in
`main.py`'s lifespan handler and retrieved everywhere else via
`get_registry()`:

```python
_registry: JobRegistry | None = None


def init_registry(concurrency: int = 2) -> JobRegistry:
    global _registry
    _registry = JobRegistry(concurrency=concurrency)
    return _registry


def get_registry() -> JobRegistry:
    if _registry is None:
        raise RuntimeError("JobRegistry not initialised")
    return _registry
```

This is plain Python's "module is a singleton" idiom. There's no
threading concern because everything runs on one event loop in one
process — the only producers (HTTP handlers) and consumer (worker) are
all async coroutines on the same loop. Were we to add multiprocess
support later, this is what would need to change.

**Per-job queue.** Every `Job` carries its own `asyncio.Queue` in
`events_q`. The worker pushes events into this queue from inside
`_drain`, and the SSE endpoint in `routers/jobs.py` reads from it.
There's a sentinel `None` value the worker pushes at the very end (in
its `finally` block) so the SSE reader can break out of its loop
cleanly. This per-job queue is what keeps multiple concurrent scans
from stepping on each other's event streams — each scan has its own
producer-consumer channel.

The `cancel_event` field is an `asyncio.Event` flipped by the cancel
endpoint and polled inside `_drain` between yielded events. It's the
single source of truth for "is this job cancelled" — set in one place,
checked in one place, no race.
