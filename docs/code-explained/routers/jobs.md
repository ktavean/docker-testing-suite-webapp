# `routers/jobs.py`

Handles Dockerfile and Compose scan lifecycle: submission (`POST
/api/jobs`), live event streaming (`GET /api/jobs/{id}/stream`), and
cancellation (`POST /api/jobs/{id}/cancel`). Submission accepts a
multipart upload of one or more files, sniffs each one as either
Dockerfile or Compose by filename, validates the byte size (1 MB
ceiling per file — anything realistic is well under), reads scanner
toggles from an optional `scanners` JSON field, and creates a `Job` in
the registry. The stream endpoint returns an SSE response that drains
the job's per-job event queue until it sees the `None` sentinel. The
cancel endpoint just flips the job's `cancel_event` flag — the worker
notices it between yielded scanner events and shuts the pipeline down
cleanly. There's deliberately no GET-status endpoint: the SSE `finish`
event already carries the full scan record, the frontend writes it to
localStorage, and any subsequent "give me that scan again" is served
from localStorage rather than from a backend that no longer remembers.

## Algorithm — SSE streaming via async generator + per-job queue

The interesting piece is the stream endpoint, which marries FastAPI's
`StreamingResponse`, an async generator yielding SSE-formatted strings,
and the per-job `asyncio.Queue` the worker pushes events into:

```python
@router.get("/jobs/{job_id}/stream")
async def stream_job(job_id: str):
    job = get_registry().get(job_id)
    if not job:
        raise HTTPException(404, "Job not found")

    async def event_gen():
        # Initial state — the client sees this before the worker starts.
        yield f"data: {json.dumps({'tool':'system','type':'init','status':job.status})}\n\n"

        while True:
            try:
                event = await asyncio.wait_for(job.events_q.get(), timeout=30)
            except asyncio.TimeoutError:
                # SSE heartbeat — keep proxies and load balancers from
                # closing an idle connection.
                yield ": keep-alive\n\n"
                continue

            if event is None:
                # Worker signalled end-of-stream — break the loop and
                # let the generator terminate, closing the SSE response.
                break
            yield f"data: {json.dumps(event)}\n\n"

    return StreamingResponse(event_gen(), media_type="text/event-stream")
```

**The shape.** Three threads of concern are interleaved:

1. **SSE formatting.** Each event becomes `data: {json}\n\n` — a single
   SSE message. The `\n\n` is required by the protocol.
2. **Queue draining.** `await job.events_q.get()` blocks the generator
   until the worker pushes the next event. This is what makes the
   stream genuinely live — the response stays open for as long as
   the queue has more to yield.
3. **Idle keep-alive.** Without periodic output, intermediate proxies
   (nginx, cloud load balancers) typically close idle connections
   after 30–60s. The keep-alive comment line is innocuous SSE syntax
   that resets those timers.

**Why an async generator and not WebSockets.** SSE is one-way (server
→ client), text-based, and works through any HTTP/1.1 proxy without
special configuration. WebSockets would need server-side ping/pong,
client-side reconnect logic, and proxy-level upgrade support. For our
"server pushes events, client just reads" use case SSE is strictly
simpler.

**Cancellation.** The cancel endpoint sets `job.cancel_event`, which
is checked inside `_drain` (in `worker.py`) between yielded scanner
events. Once that fires, the worker emits a `cancelled` warning event
and ends the pipeline, which puts the `None` sentinel on the queue,
which breaks the generator loop above, which closes the response. The
chain is intentional — no thread-level interrupt, no `asyncio.CancelledError`
fired from outside the worker. The single flag is the only mechanism.
