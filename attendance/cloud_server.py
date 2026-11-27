"""Heroku portal/API with PostgreSQL state and a private outgoing Pi worker."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import json
import os
import sqlite3
import time

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from .api import create_app
from .cloud_bridge import PiBridge, RemotePlayer, RemoteRuntime
from .config import AppConfig
from .db import Store
from .security import AppError


def create_cloud_app(config=None, *, bridge_token=None, bridge_tokens=None, worker_autostart=True):
    config = config or AppConfig.from_env()
    if not config.database_url and not config.development_http:
        raise ValueError("Heroku requires its managed DATABASE_URL; local SQLite is not durable cloud storage")
    if (not (config.capture_enabled or config.capture_v2_enabled)
            or (not config.capture_v2_enabled and config.playback_mode != "pi_alsa")
            or config.model_bundle_manifest is not None):
        raise ValueError("Cloud capture requires V1 pi_alsa or explicit V2 selection, without a local model path")
    if os.environ.get("WEB_CONCURRENCY", "1") != "1":
        raise ValueError("This prototype requires exactly one web process")
    store = Store(config)
    raw_device_tokens = bridge_tokens if bridge_tokens is not None else os.environ.get("ATTENDANCE_BRIDGE_TOKENS", "")
    bridge = PiBridge(store, bridge_token if bridge_token is not None else os.environ.get("ATTENDANCE_BRIDGE_TOKEN", ""),
                      config.capture_v2_device_id, device_tokens=raw_device_tokens)
    portal = create_app(config, capture_runtime=RemoteRuntime(bridge), hub_player=RemotePlayer(bridge),
                        worker_autostart=worker_autostart)

    @asynccontextmanager
    async def lifespan(app):
        try:
            async with portal.router.lifespan_context(portal):
                yield
        finally:
            if callable(getattr(store, "close", None)):
                store.close()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.bridge, app.state.portal = bridge, portal

    @app.exception_handler(AppError)
    async def controlled(request, exc):
        headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
        if exc.status in {429, 503}:
            headers["Retry-After"] = "2"
        return JSONResponse({"error": {"code": exc.code, "message": exc.message}}, status_code=exc.status, headers=headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        return JSONResponse({"error": {"code": "invalid_input", "message": "Check the required worker parameters"}},
                            status_code=422, headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    @app.exception_handler(sqlite3.Error)
    async def database_error(request, exc):
        return JSONResponse({"error": {"code": "database_unavailable", "message": "Account storage is unavailable; retry shortly"}},
                            status_code=503, headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Retry-After": "2"})

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request, exc):
        return JSONResponse({"error": {"code": "route_unavailable", "message": "This route or method is unavailable"}},
                            status_code=exc.status_code, headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    async def worker_body(request):
        headers = request.scope.get("headers", [])
        if (sum(len(k) + len(v) for k, v in headers) > 8192 or
                any(sum(k.lower() == name for k, _ in headers) != 1 for name in (b"host", b"authorization")) or
                sum(k.lower() == b"content-length" for k, _ in headers) > 1):
            raise AppError(400, "pi_headers", "Invalid worker request headers")
        if request.headers.get("host", "").lower() not in config.allowed_hosts:
            raise AppError(403, "pi_host", "Use the configured HTTPS portal")
        if request.headers.get("origin") is not None or request.headers.get("sec-fetch-site") is not None:
            raise AppError(403, "pi_native_only", "This endpoint is for the installed Pi worker")
        if not bridge.any_token_authorized(request.headers.get("authorization")):
            raise AppError(401, "pi_authentication", "Pi worker authentication failed")
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise AppError(415, "pi_json", "Worker requests require JSON")
        length = request.headers.get("content-length")
        if length is not None and (not length.isdigit() or int(length) > 20480):
            raise AppError(413, "pi_body", "Worker request exceeds its limit")
        async def bounded():
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > 20480:
                    raise AppError(413, "pi_body", "Worker request exceeds its limit")
                body.extend(chunk)
            return bytes(body)
        try:
            raw = await asyncio.wait_for(bounded(), 8)
            def invalid_constant(value):
                raise ValueError("Non-finite JSON is not accepted")
            value = json.loads(raw, parse_constant=invalid_constant)
            if not isinstance(value, dict):
                raise ValueError("Expected JSON object")
        except (ValueError, UnicodeError, asyncio.TimeoutError):
            raise AppError(422, "pi_json", "Invalid worker JSON") from None
        if not bridge.authorized_for(request.headers.get("authorization"), value.get("device_id") if isinstance(value.get("device_id"), str) else None):
            raise AppError(401, "pi_authentication", "Pi worker authentication failed")
        return value

    def response(value):
        return JSONResponse(value, headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    @app.post("/bridge/v1/register")
    async def register(request: Request):
        value = await worker_body(request)
        return response(await run_in_threadpool(bridge.register, value))

    @app.post("/bridge/v1/next")
    async def next_job(request: Request):
        value = await worker_body(request)
        await run_in_threadpool(bridge.register, value)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline and not bridge.stopped.is_set():
            job = await run_in_threadpool(bridge.claim, value)
            if job is not None:
                return response({"job": job})
            if await request.is_disconnected():
                break
            await asyncio.sleep(.25)
        return response({"job": None})

    @app.post("/bridge/v1/result")
    async def result(request: Request):
        value = await worker_body(request)
        return response(await run_in_threadpool(bridge.complete, value))

    from .bridge_v2_api import install_bridge_routes
    install_bridge_routes(app, portal.state.capture_v2, bridge._secret, worker_body, device_tokens=bridge._device_tokens)
    app.mount("/", portal)
    return app


def main():
    import uvicorn
    try:
        port = int(os.environ.get("PORT", "8770"))
        if not 1 <= port <= 65535:
            raise ValueError()
    except ValueError:
        raise SystemExit("Invalid PORT") from None
    # Host/origin protections do not trust client forwarding headers.
    uvicorn.run("attendance.cloud_server:create_cloud_app", factory=True, host="0.0.0.0", port=port,
                workers=1, proxy_headers=False, access_log=False, timeout_graceful_shutdown=50)


if __name__ == "__main__":
    main()
