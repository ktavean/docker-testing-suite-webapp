# `backend/worker.py`

The worker is the bridge between API routers (which only enqueue jobs)
and the actual scanner code (which produces events). It pulls jobs off
`registry.queue`, runs them under a concurrency cap, pushes events into
each job's per-job SSE queue, and ensures every job ends with a `finish`
event carrying the full scan record — that's what the frontend writes
to localStorage. Two pipelines exist (`_process_dockerfile_compose_job`
and `_process_image_job`) but both go through a shared `_drain` helper
that handles cancellation, timeouts, and unexpected exceptions
uniformly. Worker state is process-local — if the API restarts, every
in-flight job is gone, and that's deliberate: the trade-off is simpler
code and zero on-disk state versus losing in-progress work on restart.
The frontend's "refresh = scan lost" behaviour is the same property
viewed from the other side.

## Algorithm — producer-consumer with bounded concurrency

The pattern at the heart of the module:

```python
async def _handle(job: Job, registry: JobRegistry):
    """Run one job under the concurrency cap, then evict it."""
    async with registry.concurrency:
        job.status     = "running"
        job.started_at = datetime.utcnow().isoformat()
        try:
            if job.kind == "image":
                await _process_image_job(job)
            else:
                await _process_dockerfile_compose_job(job)
        finally:
            # Sentinel so any connected SSE client unblocks cleanly.
            await job.events_q.put(None)
            registry.remove(job.id)


async def worker_loop(registry: JobRegistry):
    """Pull jobs off the queue and spawn a handler task for each."""
    while True:
        job = await registry.queue.get()
        asyncio.create_task(_handle(job, registry))
```

**The shape.** Classic producer-consumer:

- **Producers** are HTTP handlers in `routers/jobs.py` and
  `routers/image_jobs.py`. They call `registry.create()`, which
  puts a `Job` onto the asyncio.Queue.
- **Consumer** is `worker_loop`, an infinite async loop awaiting
  the queue.
- **Concurrency cap** is `asyncio.Semaphore(2)` held inside `_handle`.
  The semaphore is acquired *after* the job is dequeued, so the queue
  can grow without bound but only 2 jobs are actually executing at once.

**Why spawn a task per job instead of awaiting sequentially.** If
`worker_loop` awaited `_handle` directly, the queue would be effectively
serial — only one job could ever run at a time, and the semaphore would
be redundant. By calling `asyncio.create_task`, we let multiple `_handle`
coroutines run concurrently, each grabbing a semaphore slot. The
semaphore is what actually enforces the limit.

**Why bounded concurrency at all.** Each scan can spawn 5–6 subprocesses
(hadolint, trivy×3, dive, skopeo) and make HTTP calls to OSV. Running
many in parallel would saturate CPU and hit OSV rate limits. Two is a
pragmatic cap that lets the second user get past "queued" quickly
without overloading the box.

## Algorithm — uniform termination via `_drain`

Three terminal states (completed / cancelled / failed) need identical
plumbing — emit a final event, set status, write the SSE sentinel.
The `_drain` helper consolidates them:

```python
async def _drain(job: Job, source, timeout: int):
    events: list[dict] = []

    async def push(ev: dict):
        events.append(ev)
        await job.events_q.put(ev)

    async def loop():
        async for ev in source:
            if job.cancel_event.is_set():
                await push({"tool": "system", "type": "warning",
                            "message": "✗ Scan cancelled by user"})
                raise asyncio.CancelledError
            await push(ev)

    try:
        await asyncio.wait_for(loop(), timeout=timeout)
        return events, "completed", None
    except asyncio.CancelledError:
        return events, "cancelled", None
    except asyncio.TimeoutError:
        ...
```

The pipeline-specific code becomes a thin call site that just decides
which event source and timeout to use — `_drain` handles cancellation
granularity, wall-clock timeouts, exceptions, and the dual responsibility
of "build the events list" and "push each event onto the SSE queue" all
in one place.

**Cancellation granularity.** The cancel check is *between* yielded
events. We can't interrupt a scanner mid-subprocess (that would require
killing the trivy/dive process), but at our event rates a cancel typically
lands within a second or two, which matches user expectations.
