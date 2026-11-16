from __future__ import annotations

import asyncio
import ipaddress
import logging
from contextlib import asynccontextmanager
import math
import re
import sqlite3
import threading
import time
from typing import Any, Literal

from fastapi import FastAPI, Request, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from .config import AppConfig
from .csv_export import attendance_csv as build_attendance_csv, attendance_filename
from .security import AppError
from .service import AuthService, FLAGS, CAPTURE_MAX_BYTES, _runtime_diagnostic_code


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ChallengeInput(Input):
    action: Literal["enrollment", "login", "reauthenticate"]
    login_name: str = Field(min_length=3, max_length=254)
    lesson_id: str | None = Field(default=None, max_length=64)
    invitation_token: str | None = Field(default=None, max_length=128)
    public_jwk: dict[str, Any] | None = None


class LoginInput(Input):
    login_name: str = Field(min_length=3, max_length=254)
    password: str = Field(max_length=128)
    challenge_id: str = Field(min_length=1, max_length=128)
    signature: str = Field(min_length=1, max_length=256)


class EnrollmentInput(LoginInput):
    invitation_token: str = Field(min_length=1, max_length=128)
    public_jwk: dict[str, Any]


class ReasonInput(Input):
    reason: str = Field(default="", max_length=240)


class CreateUserInput(ReasonInput):
    email: str | None = Field(default=None, min_length=3, max_length=254)
    login_name: str | None = Field(default=None, min_length=3, max_length=254)
    display_name: str = Field(min_length=1, max_length=100)
    role: Literal["student", "lecturer", "admin"]
    password: str = Field(min_length=12, max_length=128)


class ResetPasswordInput(ReasonInput):
    password: str = Field(min_length=12, max_length=128)


class AccountEmailInput(ReasonInput):
    email: str = Field(min_length=3, max_length=254)


class OwnPasswordInput(Input):
    current_password: str = Field(max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


class OwnEmailInput(Input):
    email: str = Field(min_length=3, max_length=254)
    current_password: str = Field(min_length=1, max_length=128)


class AuditEntriesInput(Input):
    event_ids: list[StrictInt] = Field(min_length=1, max_length=200)


class AuditDeleteAllInput(Input):
    through_id: StrictInt = Field(ge=1, le=9223372036854775807)


class PasswordResetRequestInput(Input):
    email: str = Field(min_length=3, max_length=254)


class PasswordResetCompleteInput(Input):
    request_id: str = Field(min_length=43, max_length=43, pattern=r"^[A-Za-z0-9_-]+$")
    code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")
    new_password: str = Field(min_length=12, max_length=128)


class ActiveInput(ReasonInput):
    active: StrictBool


class CreateClassInput(ReasonInput):
    name: str = Field(min_length=1, max_length=100)
    lecturer_id: str = Field(min_length=1, max_length=64)


class AssignInput(ReasonInput):
    lecturer_id: str = Field(min_length=1, max_length=64)


class EnrolmentInput(ReasonInput):
    student_id: str = Field(min_length=1, max_length=64)


class BulkEnrolmentInput(ReasonInput):
    student_ids: list[str] = Field(min_length=1, max_length=500)


class LessonInput(Input):
    class_id: str | None = Field(default=None, min_length=1, max_length=64)
    class_name: str | None = Field(default=None, min_length=1, max_length=100)
    title: str | None = Field(default=None, max_length=100)


class ReadyInput(Input):
    active: StrictBool
    sample_rate: StrictInt | None = None
    observed_frames: StrictInt | None = None


class CaptureChallengeInput(Input):
    capture_id: str = Field(min_length=16, max_length=64, pattern=r"^[A-Fa-f0-9-]+$")
    pcm_sha256: str = Field(min_length=64, max_length=64, pattern=r"^[a-f0-9]+$")
    sample_rate: StrictInt
    sample_count: StrictInt


class ReceiptInput(Input):
    receipt_token: str = Field(min_length=1, max_length=128)


class ResultProofInput(ReceiptInput):
    challenge_id: str = Field(min_length=1, max_length=128)
    signature: str = Field(min_length=1, max_length=256)


class ManualInput(ReasonInput):
    present: StrictBool


def error_response(status, code, message, *, account_switch_lock=None, retry_after_seconds=None):
    headers = {"Retry-After": "2"} if status in {429, 503} else None
    value = {"error": {"code": code, "message": message}, **FLAGS}
    if account_switch_lock is not None:
        value["account_switch_lock"] = account_switch_lock
        value["retry_after_seconds"] = retry_after_seconds
        headers = {"Retry-After": str(retry_after_seconds)}
    return JSONResponse(value, status_code=status, headers=headers)


def app_error_response(exc):
    return error_response(exc.status, exc.code, exc.message,
                          account_switch_lock=getattr(exc, "account_switch_lock", None),
                          retry_after_seconds=getattr(exc, "retry_after_seconds", None))


def create_app(config: AppConfig | None = None, clock=None, capture_runtime=None, playback_builder=None, worker_autostart=True, hub_player=None, mail_sender=None) -> FastAPI:
    config = config or AppConfig.from_env()
    if capture_runtime is None and config.model_bundle_manifest is not None:
        try:
            from .onnx_runtime import OnnxDigitRuntime
            capture_runtime = OnnxDigitRuntime(config.model_bundle_manifest, config.model_manifest_sha256)
        except Exception as exc:
            logging.getLogger("attendance.runtime").warning(
                "Acoustic model constructor failed: %s", _runtime_diagnostic_code(type(exc).__name__ + ":"))
            capture_runtime = None  # Explicit failed/unavailable runtime never creates acceptance.
    if hub_player is None and config.playback_mode == "pi_alsa":
        from .hub_audio import AlsaHubPlayer
        hub_player = AlsaHubPlayer(config.alsa_device)
    service = AuthService(config, clock, capture_runtime=capture_runtime, playback_builder=playback_builder, hub_player=hub_player, mail_sender=mail_sender)
    @asynccontextmanager
    async def lifespan(app):
        if worker_autostart and not config.capture_v2_enabled:
            service.start_capture_worker()
        try:
            yield
        finally:
            service._worker_stop.set()
            if callable(getattr(capture_runtime, "close", None)):
                capture_runtime.close()
            service.stop_capture_worker()
            service.password_recovery.close()
            if callable(getattr(service.store, "close", None)):
                service.store.close()
    app = FastAPI(title="Acoustic attendance", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.service, app.state.store, app.state.config = service, service.store, config
    slots = threading.BoundedSemaphore(150)
    upload_slots = threading.BoundedSemaphore(12)

    def security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        microphone_enabled = service._capture_active()
        response.headers["Permissions-Policy"] = (
            "microphone=(self), geolocation=(self), camera=()"
            if microphone_enabled
            else "microphone=(), geolocation=(), camera=()"
        )
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        if config.secure_cookies:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    def context(request: Request, mutation=False):
        return service.context(request.cookies.get(config.cookie_name("browser")),
                               request.cookies.get(config.cookie_name("csrf")),
                               request.headers.get("X-CSRF-Token"), mutation=mutation)

    def checked_principal(request: Request, ctx=None, *, required=True):
        current = service.principal(request.cookies.get(config.cookie_name("session")),
                                    ctx if ctx is not None else context(request), required=required)
        expected_id = request.headers.get("X-Account-ID")
        if expected_id is not None and (current is None or expected_id != current.user["id"]):
            raise AppError(409, "account_context_changed",
                           "The signed-in account changed; refresh this portal before continuing")
        return current

    def actor(request: Request):
        return checked_principal(request)

    def ip(request: Request):
        if not config.development_http:
            forwarded = request.headers.get("x-forwarded-for")
            if forwarded:
                candidate = forwarded[-512:].rsplit(",", 1)[-1].strip()
                try:
                    return str(ipaddress.ip_address(candidate))
                except ValueError:
                    pass
        return request.client.host if request.client else "unavailable"

    def set_cookie(response, purpose, value, maximum):
        response.set_cookie(config.cookie_name(purpose), value, max_age=max(1, int(maximum)),
                            path="/", secure=config.secure_cookies, httponly=True, samesite="strict")

    @app.exception_handler(AppError)
    async def controlled_error(request, exc):
        return app_error_response(exc)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        # FastAPI's default detail includes offending secret input; never echo it.
        return error_response(422, "invalid_input", "Check the required fields, types and input lengths")

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request, exc):
        return error_response(exc.status_code, "route_unavailable", "This route or method is unavailable")

    @app.middleware("http")
    async def request_guard(request: Request, call_next):
        if not slots.acquire(blocking=False):
            return security_headers(error_response(503, "service_busy", "The portal is busy; retry shortly"))
        upload_slot = False
        try:
            raw_headers = request.scope.get("headers", [])
            for field in (b"host", b"origin", b"sec-fetch-site", b"sec-fetch-mode", b"sec-fetch-dest", b"x-csrf-token", b"x-account-id", b"content-length", b"x-capture-id", b"x-capture-challenge", b"x-capture-signature", b"x-chunk-sha256"):
                if sum(k.lower() == field for k, _ in raw_headers) > 1:
                    raise AppError(400, "invalid_request", "Duplicate request protection headers are not accepted")
            if sum(len(k) + len(v) for k, v in raw_headers) > 16384:
                raise AppError(431, "headers_too_large", "Request headers exceed the portal limit")
            if request.headers.get("host", "").lower() not in config.allowed_hosts:
                raise AppError(403, "unexpected_host", "Use the configured portal address")
            origin = request.headers.get("origin")
            if origin is not None and origin != config.origin:
                raise AppError(403, "unexpected_origin", "Use this portal's own page")
            # External links may open only the inert top-level homepage.
            # Metadata absent altogether keeps older-browser compatibility;
            # a cross-site claim requires both navigation/document markers.
            homepage_navigation = (request.method == "GET" and request.url.path == "/"
                                   and request.headers.get("sec-fetch-mode") == "navigate"
                                   and request.headers.get("sec-fetch-dest") == "document")
            if request.headers.get("sec-fetch-site") == "cross-site" and not homepage_navigation:
                raise AppError(403, "cross_site_request", "Cross-site requests are not accepted")
            if config.capture_v2_enabled and (request.url.path.startswith(("/api/rounds/","/api/lecturer/rounds/","/api/captures/")) or re.fullmatch(r"/api/(?:lecturer/)?lessons/[^/]+/rounds?",request.url.path)):
                raise AppError(409,"capture_version","Use the explicitly configured whole-record capture flow")
            if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                request.state.hash_deadline = time.monotonic() + (20 if config.database_url else 40)
                if origin != config.origin:
                    raise AppError(403, "unexpected_origin", "A same-origin portal request is required")
                capture_path = request.method == "POST" and re.fullmatch(r"/api/rounds/[^/]+/captures", request.url.path) is not None
                raw_capture = request.method == "POST" and re.fullmatch(r"/api/rounds/[a-f0-9]{32}/captures", request.url.path) is not None
                v2_chunk = request.method == "PUT" and re.fullmatch(r"/api/v2/recordings/[a-f0-9]{32}/chunks/[0-9]+", request.url.path) is not None
                if capture_path and not raw_capture:
                    raise AppError(422, "invalid_round", "Use the exact capture round address provided by the portal")
                content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                if content_type != ("audio/wav" if raw_capture else "application/octet-stream" if v2_chunk else "application/json"):
                    raise AppError(415, "wav_required" if raw_capture else "json_required", "Use the portal's expected request media format")
                ctx = await run_in_threadpool(context, request, True)
                limit = CAPTURE_MAX_BYTES if raw_capture else 262144 if v2_chunk else 16384
                if raw_capture or v2_chunk:
                    service._capture_enabled()
                    request.state.capture_actor = await run_in_threadpool(checked_principal, request, ctx)
                    if request.state.capture_actor.user["role"] != "student":
                        raise AppError(403, "forbidden", "Only an enrolled student may upload a capture")
                    if not upload_slots.acquire(blocking=False):
                        raise AppError(503, "capture_capacity", "Capture upload capacity is busy; retry this same payload shortly")
                    upload_slot = True
                length = request.headers.get("content-length")
                if length is not None and (not length.isdigit() or int(length) > limit):
                    raise AppError(413, "body_too_large", "The request exceeds its bounded media limit")
                async def read_body():
                    body = bytearray()
                    async for chunk in request.stream():
                        if len(body) + len(chunk) > limit:
                            raise AppError(413, "body_too_large", "The request exceeds its bounded media limit")
                        body.extend(chunk)
                    return bytes(body)
                try:
                    request._body = await asyncio.wait_for(read_body(), timeout=15)
                except TimeoutError as exc:
                    raise AppError(408, "request_timeout", "Account request body did not arrive in time") from exc
                if length is not None and int(length) != len(request._body):
                    raise AppError(400, "invalid_request", "The request length is inconsistent")
                request.state.full_received_at = service.now()
            response = await call_next(request)
        except AppError as exc:
            response = app_error_response(exc)
        except sqlite3.Error:
            response = error_response(503, "database_unavailable", "Account storage is unavailable; retry or contact the operator")
        except Exception:
            response = error_response(500, "service_error", "The account request could not complete; contact the operator")
        finally:
            if upload_slot:
                upload_slots.release()
            slots.release()
        return security_headers(response)

    @app.get("/health/live")
    def live():
        return {"status": "ok", "stage": "M2" if config.capture_enabled or config.capture_v2_enabled else "M1"}

    @app.get("/health/ready")
    def ready():
        with service.store.connection() as db:
            if db.execute("SELECT version FROM schema_version").fetchone()[0] != service.store.schema_version:
                raise AppError(503, "database_unavailable", "Account storage is unavailable")
            feats = service.features(db=db)
        capture_requested=config.capture_enabled or config.capture_v2_enabled
        value = {"status": "ready", "stage": "M2" if capture_requested else "M1",
                 "readiness_scope": "database_and_model" if capture_requested else "manual_only",
                 **feats}
        if capture_requested and not value["automatic_verification_enabled"]:
            value["status"] = "not_ready"
            value["error"] = {"code": "acoustic_unavailable",
                              "message": "The configured acoustic service is unavailable; contact the operator"}
            return JSONResponse(value, status_code=503, headers={"Retry-After": "2"})
        return value

    @app.get("/api/auth/bootstrap")
    def bootstrap(request: Request):
        service.rates.check("bootstrap-ip:" + ip(request), 300, service.now())
        value, cookies = service.bootstrap(request.cookies.get(config.cookie_name("browser")),
                                           request.cookies.get(config.cookie_name("csrf")),
                                           request.cookies.get(config.cookie_name("session")))
        response = JSONResponse(value)
        for purpose, raw in cookies.items():
            set_cookie(response, purpose, raw, config.browser_seconds)
        return response

    @app.post("/api/auth/challenge")
    def challenge(data: ChallengeInput, request: Request):
        ctx = context(request)
        current = checked_principal(request, ctx, required=False)
        return service.challenge(ctx, data.model_dump(), current)

    @app.post("/api/enrollment/complete")
    def enrollment(data: EnrollmentInput, request: Request):
        ctx = context(request)
        checked_principal(request, ctx, required=False)
        return service.complete_enrollment(ctx, data.model_dump(), ip(request), hash_deadline=request.state.hash_deadline)

    def login_response(data, request, renew=False):
        ctx = context(request)
        checked_principal(request, ctx, required=False)
        value, raw = service.authenticate(ctx, data.model_dump(), ip(request),
                                          request.cookies.get(config.cookie_name("session")), reauthenticate=renew,
                                          hash_deadline=request.state.hash_deadline)
        response = JSONResponse(value)
        set_cookie(response, "session", raw, math.ceil(value["expires_at"] - service.now()))
        return response

    @app.post("/api/auth/login")
    def login(data: LoginInput, request: Request):
        return login_response(data, request)

    @app.post("/api/auth/reauthenticate")
    def reauthenticate(data: LoginInput, request: Request):
        return login_response(data, request, True)

    @app.post("/api/auth/logout")
    def logout(data: Input, request: Request):
        value = service.logout(actor(request))
        response = JSONResponse(value)
        response.delete_cookie(config.cookie_name("session"), path="/", secure=config.secure_cookies, httponly=True, samesite="strict")
        return response

    @app.get("/api/me")
    def me(request: Request):
        return service.me(actor(request))

    @app.post("/api/me/password")
    def own_password(data: OwnPasswordInput, request: Request):
        value = service.change_own_password(actor(request), data.current_password, data.new_password,
                                            hash_deadline=request.state.hash_deadline)
        response = JSONResponse(value)
        response.delete_cookie(config.cookie_name("session"), path="/", secure=config.secure_cookies, httponly=True, samesite="strict")
        return response

    @app.post("/api/me/email")
    def own_email(data: OwnEmailInput, request: Request):
        value = service.change_own_email(actor(request), data.email, data.current_password,
                                         hash_deadline=request.state.hash_deadline)
        response = JSONResponse(value)
        if value["sign_in_required"]:
            response.delete_cookie(config.cookie_name("session"), path="/", secure=config.secure_cookies, httponly=True, samesite="strict")
        return response

    @app.post("/api/auth/password-reset/request")
    def request_password_reset(data: PasswordResetRequestInput, request: Request):
        return service.password_recovery.request(context(request), data.email, ip(request))

    @app.post("/api/auth/password-reset/complete")
    def complete_password_reset(data: PasswordResetCompleteInput, request: Request):
        value = service.password_recovery.complete(
            context(request), data.request_id, data.code, data.new_password,
            hash_deadline=getattr(request.state, "hash_deadline", None),
        )
        response = JSONResponse(value)
        # Recovery never authenticates or changes a registered browser key.
        response.delete_cookie(config.cookie_name("session"), path="/", secure=config.secure_cookies, httponly=True, samesite="strict")
        return response

    @app.get("/api/admin/users")
    def users(request: Request):
        return service.list_users(actor(request))

    @app.post("/api/admin/users")
    def create_user(data: CreateUserInput, request: Request):
        return service.create_user(actor(request), **data.model_dump(), hash_deadline=request.state.hash_deadline)

    @app.post("/api/admin/users/{user_id}/invitation")
    def invitation(user_id: str, data: ReasonInput, request: Request):
        return service.invite_user(actor(request), user_id, data.reason)

    @app.put("/api/admin/users/{user_id}/email")
    def account_email(user_id: str, data: AccountEmailInput, request: Request):
        return service.set_email(actor(request), user_id, data.email, data.reason)

    @app.post("/api/admin/users/{user_id}/device-reset")
    def device_reset(user_id: str, data: ReasonInput, request: Request):
        return service.reset_device(actor(request), user_id, data.reason)

    @app.post("/api/admin/users/{user_id}/password-reset")
    def password_reset(user_id: str, data: ResetPasswordInput, request: Request):
        return service.reset_password(actor(request), user_id, data.password, data.reason, hash_deadline=request.state.hash_deadline)

    @app.post("/api/admin/users/{user_id}/active")
    def active(user_id: str, data: ActiveInput, request: Request):
        return service.set_active(actor(request), user_id, data.active, data.reason)

    @app.get("/api/admin/classes")
    def admin_classes(request: Request):
        return service.list_classes(actor(request), admin=True)

    @app.post("/api/admin/classes")
    def create_class(data: CreateClassInput, request: Request):
        return service.create_class(actor(request), data.name, data.lecturer_id, data.reason)

    @app.put("/api/admin/classes/{class_id}/lecturer")
    def assign(class_id: str, data: AssignInput, request: Request):
        return service.assign_lecturer(actor(request), class_id, data.lecturer_id, data.reason)

    @app.delete("/api/admin/classes/{class_id}")
    def delete_class(class_id: str, request: Request, data: ReasonInput | None = None):
        return service.delete_class(actor(request), class_id, data.reason if data else "")

    @app.get("/api/admin/classes/{class_id}/roster")
    def admin_roster(class_id: str, request: Request):
        return service.roster(actor(request), class_id, admin=True)

    @app.post("/api/admin/classes/{class_id}/enrolments")
    def enrolment(class_id: str, data: EnrolmentInput, request: Request):
        return service.set_enrolment(actor(request), class_id, data.student_id, data.reason)

    @app.post("/api/admin/classes/{class_id}/enrolments/bulk")
    def bulk_enrolment(class_id: str, data: BulkEnrolmentInput, request: Request):
        return service.set_enrolment_bulk(actor(request), class_id, data.student_ids, data.reason)

    @app.delete("/api/admin/classes/{class_id}/enrolments/{student_id}")
    def remove_enrolment(class_id: str, student_id: str, data: ReasonInput, request: Request):
        return service.set_enrolment(actor(request), class_id, student_id, data.reason, enrolled=False)

    @app.get("/api/admin/audit")
    def audit(request: Request, limit: int = 100, deleted: bool = False):
        return service.audit(actor(request), limit, deleted=deleted)

    @app.post("/api/admin/audit/delete")
    def delete_activity(data: AuditEntriesInput, request: Request):
        return service.set_audit_deleted(actor(request), data.event_ids, deleted=True)

    @app.post("/api/admin/audit/delete-all")
    def delete_all_activity(data: AuditDeleteAllInput, request: Request):
        return service.delete_all_audit(actor(request), data.through_id)

    @app.post("/api/admin/audit/restore")
    def restore_activity(data: AuditEntriesInput, request: Request):
        return service.set_audit_deleted(actor(request), data.event_ids, deleted=False)

    @app.get("/api/lecturer/classes")
    def lecturer_classes(request: Request):
        return service.list_classes(actor(request))

    @app.get("/api/lecturer/classes/{class_id}/roster")
    def lecturer_roster(class_id: str, request: Request):
        return service.roster(actor(request), class_id)

    @app.post("/api/lecturer/lessons")
    def create_lesson(data: LessonInput, request: Request):
        return service.create_lesson(actor(request), data.class_id, data.title, class_name=data.class_name)

    @app.get("/api/lecturer/lessons")
    def lecturer_lessons(request: Request):
        return service.list_lessons(actor(request))

    @app.post("/api/lecturer/lessons/{lesson_id}/close")
    def close(lesson_id: str, data: ReasonInput, request: Request):
        return service.close_lesson(actor(request), lesson_id, data.reason)

    @app.get("/api/me/lessons")
    def student_lessons(request: Request, history: bool = False):
        return service.list_lessons(actor(request), student=True, include_closed=history)

    @app.get("/api/me/attendance-history")
    def attendance_history(request: Request, start_date: str | None = None, end_date: str | None = None):
        return service.attendance_history(actor(request), start_date, end_date)

    @app.post("/api/lessons/{lesson_id}/enter")
    def enter(lesson_id: str, data: Input, request: Request):
        return service.enter_lesson(actor(request), lesson_id)

    @app.get("/api/capture/info")
    def capture_info(request: Request):
        return service.capture_info(actor(request))

    @app.get("/api/capture/public-cue.wav")
    def public_cue(request: Request):
        return Response(service.public_cue(actor(request)), media_type="audio/wav")

    @app.post("/api/lecturer/lessons/{lesson_id}/rounds")
    def prepare_round(lesson_id: str, data: Input, request: Request):
        return service.prepare_round(actor(request), lesson_id)

    @app.get("/api/lecturer/lessons/{lesson_id}/round")
    def teacher_round(lesson_id: str, request: Request):
        return service.teacher_current_round(actor(request), lesson_id)

    @app.get("/api/lecturer/rounds/{round_id}/readiness")
    def round_readiness(round_id: str, request: Request):
        return service.readiness(actor(request), round_id)

    @app.post("/api/lecturer/rounds/{round_id}/start")
    def start_round(round_id: str, data: Input, request: Request):
        return service.start_round(actor(request), round_id)

    @app.post("/api/lecturer/rounds/{round_id}/playback")
    def playback(round_id: str, data: Input, request: Request):
        return Response(service.playback(actor(request), round_id), media_type="audio/wav",
                        headers={"X-Playback-Mode": "browser_development", "X-Physical-Playback-Attested": "false"})

    @app.post("/api/lecturer/rounds/{round_id}/play-on-hub")
    def play_on_hub(round_id: str, data: Input, request: Request):
        return service.play_on_hub(actor(request), round_id)

    @app.get("/api/lecturer/lessons/{lesson_id}/attendance")
    def lesson_attendance(lesson_id: str, request: Request):
        return service.lesson_attendance(actor(request), lesson_id)

    @app.post("/api/lecturer/lessons/{lesson_id}/attendance/{student_id}/manual")
    def manual_attendance(lesson_id: str, student_id: str, data: ManualInput, request: Request):
        return service.manual_lesson_attendance(actor(request), lesson_id, student_id, data.present, data.reason)

    @app.get("/api/lecturer/lessons/{lesson_id}/attendance.csv")
    def attendance_csv(lesson_id: str, request: Request):
        report = service.lesson_attendance(actor(request), lesson_id)
        return Response(build_attendance_csv(report), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{attendance_filename(report["lesson"])}"'})

    @app.post("/api/lecturer/rounds/{round_id}/close")
    def close_round(round_id: str, data: ReasonInput, request: Request):
        return service.close_round(actor(request), round_id, data.reason)

    @app.get("/api/lessons/{lesson_id}/round")
    def student_round(lesson_id: str, request: Request):
        return service.current_round(actor(request), lesson_id)

    @app.get("/api/lessons/{lesson_id}/attendance")
    def own_attendance(lesson_id: str, request: Request):
        return service.student_attendance(actor(request), lesson_id)

    @app.post("/api/lessons/{lesson_id}/attendance/review")
    def request_attendance_review(lesson_id: str, data: ReasonInput, request: Request):
        return service.request_attendance_review(actor(request), lesson_id, data.reason)

    @app.post("/api/rounds/{round_id}/ready")
    def set_ready(round_id: str, data: ReadyInput, request: Request):
        return service.set_ready(actor(request), round_id, **data.model_dump())

    @app.post("/api/rounds/{round_id}/capture-challenge")
    def capture_challenge(round_id: str, data: CaptureChallengeInput, request: Request):
        return service.capture_challenge(actor(request), round_id, **data.model_dump())

    @app.post("/api/rounds/{round_id}/captures")
    async def capture_upload(round_id: str, request: Request):
        if getattr(request.state, "capture_actor", None) is None or not hasattr(request.state, "full_received_at"):
            raise AppError(415, "wav_required", "Use the portal's signed WAV capture request")
        fields = [request.headers.get(name, "") for name in ("X-Capture-ID", "X-Capture-Challenge", "X-Capture-Signature")]
        if not all(fields) or len(fields[0]) > 64 or len(fields[1]) > 128 or len(fields[2]) > 256:
            raise AppError(422, "invalid_capture_proof", "The capture identity and signature headers are required")
        # A separate thread keeps SQLite/proof verification off the event loop.
        from starlette.concurrency import run_in_threadpool
        return await run_in_threadpool(service.admit_capture, request.state.capture_actor, round_id, *fields,
                                       await request.body(), received_at=request.state.full_received_at)

    @app.get("/api/captures/{capture_id}")
    def capture_result(capture_id: str, request: Request):
        return service.capture_result(actor(request), capture_id)

    @app.post("/api/rounds/{round_id}/help")
    def capture_help(round_id: str, data: ReasonInput, request: Request):
        return service.capture_help(actor(request), round_id, data.reason)

    @app.post("/api/lecturer/captures/{capture_id}/manual")
    def manual_capture(capture_id: str, data: ManualInput, request: Request):
        return service.manual_capture(actor(request), capture_id, data.present, data.reason)

    @app.post("/api/captures/{capture_id}/result-challenge")
    def result_challenge(capture_id: str, data: ReceiptInput, request: Request):
        ctx = context(request)
        checked_principal(request, ctx, required=False)
        return service.result_challenge(ctx, capture_id, data.receipt_token)

    @app.post("/api/captures/{capture_id}/result")
    def result_with_proof(capture_id: str, data: ResultProofInput, request: Request):
        ctx = context(request)
        checked_principal(request, ctx, required=False)
        return service.result_with_proof(ctx, capture_id, **data.model_dump())

    @app.get("/")
    def index():
        path = config.web_dir / "index.html"
        if not path.is_file():
            raise HTTPException(404)
        return FileResponse(path, media_type="text/html")

    @app.get("/app.js")
    def javascript():
        path = config.web_dir / "app.js"
        if not path.is_file():
            raise HTTPException(404)
        return FileResponse(path, media_type="text/javascript")

    @app.get("/styles.css")
    def css():
        path = config.web_dir / "styles.css"
        if not path.is_file():
            raise HTTPException(404)
        return FileResponse(path, media_type="text/css")

    @app.get("/capture-engine.js")
    @app.get("/capture-worklet.js")
    @app.get("/capture-ui.js")
    @app.get("/capture-v2.js")
    @app.get("/capture-v2-engine.js")
    def capture_javascript(request: Request):
        path = config.web_dir / request.url.path.lstrip("/")
        if not path.is_file():
            raise HTTPException(404)
        return FileResponse(path, media_type="text/javascript")

    from .capture_v2_api import install_routes
    install_routes(app, service, actor)
    return app
