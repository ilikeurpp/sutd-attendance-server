"""Native authenticated control and bounded binary WAV transfer for Pi v2."""
import hmac
from fastapi import Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from .capture_v2 import ID, require


def install_bridge_routes(app, engine, bridge_secret, worker_body, device_tokens=None):
    device_tokens = dict(device_tokens or {})
    def output(value):
        return JSONResponse(value, headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"})

    @app.post("/bridge/v2/register")
    async def register(request: Request):
        value=await worker_body(request)
        return output(await run_in_threadpool(engine.register,value))

    @app.post("/bridge/v2/next")
    async def next_job(request: Request):
        value=await worker_body(request)
        return output(await run_in_threadpool(engine.next_job,value))

    @app.post("/bridge/v2/jobs/{job_id}/heartbeat")
    async def heartbeat(job_id: str, request: Request):
        require(ID.fullmatch(job_id))
        value=await worker_body(request)
        return output(await run_in_threadpool(engine.heartbeat,job_id,value))

    @app.post("/bridge/v2/result")
    async def result(request: Request):
        value=await worker_body(request)
        return output(await run_in_threadpool(engine.complete,value))

    @app.get("/bridge/v2/jobs/{job_id}/audio")
    async def audio(job_id: str, offset: int, length: int, request: Request):
        headers=request.scope.get("headers",[])
        require(sum(len(k)+len(v) for k,v in headers)<=8192,"pi_headers","Invalid worker headers",400)
        for name in (b"host",b"authorization",b"x-pi-session",b"x-job-lease"):
            require(sum(k.lower()==name for k,_ in headers)==1,"pi_headers","Duplicate/missing worker protection header",400)
        authorization=request.headers.get("authorization","")
        if device_tokens:
            candidates = ([bridge_secret] if bridge_secret else []) + list(device_tokens.values())
            auth_bytes = authorization.encode("utf-8")
            any_ok = False
            for tok in candidates:
                if hmac.compare_digest(auth_bytes, ("Bearer " + tok).encode("ascii")):
                    any_ok = True
            require(any_ok,"pi_authentication","Worker authentication failed",401)
        else:
            require(hmac.compare_digest(authorization.encode("utf-8"),("Bearer "+bridge_secret).encode("ascii")),"pi_authentication","Worker authentication failed",401)
        require(request.headers.get("host","").lower() in engine.config.allowed_hosts and request.headers.get("origin") is None and request.headers.get("sec-fetch-site") is None,"pi_native_only","Use the native worker on the configured origin",403)
        require(ID.fullmatch(job_id) and ID.fullmatch(request.headers.get("x-pi-session","")))
        require(len(request.query_params.getlist("offset"))==1 and len(request.query_params.getlist("length"))==1 and set(request.query_params)=={"offset","length"})
        if device_tokens:
            bound_dev = await run_in_threadpool(engine.leased_device_id, job_id, request.headers["x-pi-session"], request.headers["x-job-lease"])
            expected_tok = device_tokens.get(bound_dev, bridge_secret) if bound_dev is not None else bridge_secret
            require(bool(expected_tok) and hmac.compare_digest(authorization.encode("utf-8"), ("Bearer " + expected_tok).encode("ascii")), "pi_authentication", "Worker authentication failed", 401)
        raw=await run_in_threadpool(engine.audio,job_id,request.headers["x-pi-session"],request.headers["x-job-lease"],offset,length)
        return Response(raw,media_type="application/octet-stream",headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-Audio-Offset":str(offset)})
