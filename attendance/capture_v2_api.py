"""Routes share existing principal, CSRF and origin guards; no cloud ML."""
from fastapi import Request
from .capture_v2 import CaptureV2, require


def install_routes(app, service, actor):
    engine = CaptureV2(service)
    app.state.capture_v2 = engine
    if service.config.capture_v2_enabled:
        service.capture_runtime = engine

    @app.get("/api/v2/info")
    def info(request: Request):
        actor(request)
        return engine.info()

    @app.post("/api/v2/lecturer/lessons/{lesson_id}/rounds")
    def prepare(lesson_id: str, data: dict, request: Request):
        require(isinstance(data, dict) and set(data) <= {"location", "device_id"})
        return engine.prepare(actor(request), lesson_id, location=data.get("location"), device_id=data.get("device_id"))

    @app.get("/api/v2/lecturer/lessons/{lesson_id}/round")
    def teacher_current(lesson_id: str, request: Request):
        return engine.current(actor(request), lesson_id, teacher=True)

    @app.get("/api/v2/lecturer/rounds/{round_id}/readiness")
    def readiness(round_id: str, request: Request):
        return engine.readiness(actor(request), round_id)

    @app.post("/api/v2/lecturer/rounds/{round_id}/start")
    def start(round_id: str, data: dict, request: Request):
        require(not data)
        return engine.start(actor(request), round_id)

    @app.post("/api/v2/lecturer/rounds/{round_id}/location")
    def round_location(round_id: str, data: dict, request: Request):
        require(isinstance(data, dict) and set(data) == {"location"})
        return engine.set_round_location(actor(request), round_id, data["location"])

    @app.post("/api/v2/lecturer/rounds/{round_id}/location/ignore")
    def ignore_location(round_id: str, data: dict, request: Request):
        require(not data)
        return engine.ignore_round_location(actor(request), round_id)

    @app.post("/api/v2/lecturer/rounds/{round_id}/device")
    def set_round_device(round_id: str, data: dict, request: Request):
        require(isinstance(data, dict) and set(data) == {"device_id"})
        return engine.set_round_device(actor(request), round_id, data.get("device_id"))

    @app.post("/api/v2/lecturer/rounds/{round_id}/play-on-hub")
    def play(round_id: str, data: dict, request: Request):
        require(isinstance(data, dict) and set(data) <= {"location", "device_id"})
        return engine.play(actor(request), round_id, location=data.get("location"), device_id=data.get("device_id"))

    @app.post("/api/v2/lecturer/rounds/{round_id}/close")
    def close(round_id: str, data: dict, request: Request):
        require(set(data)<={"reason"})
        return engine.close(actor(request), round_id, data.get("reason",""))

    @app.get("/api/v2/lessons/{lesson_id}/round")
    def current(lesson_id: str, request: Request):
        return engine.current(actor(request), lesson_id)

    @app.post("/api/v2/rounds/{round_id}/recordings")
    def reserve(round_id: str, data: dict, request: Request):
        require(isinstance(data, dict) and {"recording_id", "sample_rate", "max_seconds"} <= set(data) <= {"recording_id", "sample_rate", "max_seconds", "location"})
        return engine.reserve(actor(request), round_id, data)

    @app.post("/api/v2/rounds/{round_id}/ready")
    def ready(round_id: str, data: dict, request: Request):
        require(set(data)=={"active","recording_id","sample_rate","observed_frames"})
        return engine.ready(actor(request), round_id, data)

    @app.get("/api/v2/recordings/{recording_id}")
    def recording(recording_id: str, request: Request):
        return engine.get_recording(actor(request), recording_id)

    @app.put("/api/v2/recordings/{recording_id}/chunks/{index}")
    async def chunk(recording_id: str, index: int, request: Request):
        from starlette.concurrency import run_in_threadpool
        principal = getattr(request.state, "capture_actor", None) or await run_in_threadpool(actor, request)
        audio = await request.body()
        return await run_in_threadpool(engine.chunk, principal, recording_id, index, audio, request.headers.get("x-chunk-sha256"))

    @app.post("/api/v2/recordings/{recording_id}/seal-challenge")
    def challenge(recording_id: str, data: dict, request: Request):
        return engine.challenge(actor(request), recording_id, data)

    @app.post("/api/v2/recordings/{recording_id}/seal")
    def seal(recording_id: str, data: dict, request: Request):
        require(set(data)=={"challenge_id","signature"})
        return engine.seal(actor(request), recording_id, data)

    @app.post("/api/v2/recordings/{recording_id}/cancel")
    def cancel(recording_id: str, data: dict, request: Request):
        require(set(data)<={"reason"})
        return engine.cancel(actor(request), recording_id, data.get("reason",""))

    return engine
