# `backend/main.py`

The FastAPI application's entry point. This is intentionally short —
its only jobs are wiring the application together and giving the
worker something to live in. The `lifespan` context manager bootstraps
the in-memory `JobRegistry` (concurrency cap of 2), launches the
`worker_loop` as a background task, and tears it down cleanly on
shutdown. CORS is wide open (`allow_origins=["*"]`) because the only
deployment scenario is a single-process container where the frontend
either lives at the same origin or runs locally under Vite during
development — there's no multi-origin trust boundary to protect. Four
routers (`jobs`, `image_jobs`, `remediate`, `report`) are mounted under
`/api`. The `/api/health` endpoint exists for liveness checks and tells
nginx the backend is ready. Finally, when the static SPA bundle is
present at `/app/static`, a catch-all route serves `index.html` for any
unmatched path. Note that in the production container this catch-all is
effectively dead code: nginx sits in front on `:8080` and serves the
SPA itself via `try_files`, so a request for `/` never reaches uvicorn.
The catch-all exists purely so that running bare `uvicorn main:app`
(no nginx) still yields a complete, browsable app — a development
convenience, not the production serving path.

## No notable algorithm

This file contains no algorithm in the textbook sense — it's
declarative configuration plus FastAPI's lifespan plumbing. The only
non-obvious bit is the lifespan handler itself:

```python
@asynccontextmanager
async def lifespan(app: FastAPI):
    registry = init_registry(concurrency=2)
    worker = asyncio.create_task(worker_loop(registry))
    logger.info("DHH v0.8 started — in-memory registry, no DB")
    try:
        yield
    finally:
        worker.cancel()
        try:
            await worker
        except asyncio.CancelledError:
            pass
```

This is the standard pattern for starting a long-lived background task
in a FastAPI app: spawn it before `yield`, cancel and await it after.
The `await worker` in the `finally` block matters because cancelling a
task just *signals* it; the task isn't actually finished until you
await it. Awaiting also re-raises any exception the task hit, which
we want to know about — the inner try/except suppresses only the
expected `CancelledError`.

The SPA-serving block at the bottom uses a runtime check:

```python
if os.path.exists(STATIC_DIR):
    app.mount("/assets", StaticFiles(directory=f"{STATIC_DIR}/assets"), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        return FileResponse(f"{STATIC_DIR}/index.html")
```

The catch-all route only registers if `/app/static` actually exists,
which keeps local development (where the SPA runs under Vite at
`:5173`) from intercepting routes incorrectly. When it does register,
it matches anything that isn't `/api/*` or `/assets/*` and serves
`index.html`. In the container this only matters if something talks to
uvicorn's `:8000` directly — through nginx on `:8080` the SPA is served
by nginx and this route is never hit.
