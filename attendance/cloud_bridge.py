"""Bounded, durable transport to the classroom Pi. No inference occurs here."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
import uuid

from .security import AppError

# The manifest identity is checked against the existing release, not an expected digit.
MODEL_MANIFEST = "6a6546a00a0c19fa8798d01530c8da7d698d78cdeaf4656543ca4f4f21d5ee4a"
RULE = "12527269ee56ad77e3bd91f7d4f0c1720000d9358e2e5528c7886f0a75fe1cee"
MAX_WAV = 1152044
HEARTBEAT_SECONDS = 20
_ID = re.compile(r"[a-f0-9]{32}")


def packed(value):
    return json.dumps(value, allow_nan=False, separators=(",", ":"), sort_keys=True)


def parse_bridge_tokens(raw):
    if not raw:
        return {}
    data = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(data, dict):
        raise ValueError("ATTENDANCE_BRIDGE_TOKENS must be a JSON object mapping device_id to token")
    parsed = {}
    for dev_id, tok in data.items():
        if not isinstance(dev_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", dev_id):
            raise ValueError("Invalid device ID in ATTENDANCE_BRIDGE_TOKENS")
        if not isinstance(tok, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", tok):
            raise ValueError("Invalid token in ATTENDANCE_BRIDGE_TOKENS")
        parsed[dev_id] = tok
    return parsed


class PiBridge:
    def __init__(self, store, secret, device_id="pi-classroom-01", clock=time.time, *, device_tokens=None):
        self._device_tokens = parse_bridge_tokens(device_tokens)
        if not isinstance(secret, str) or (secret == "" and not self._device_tokens) or (secret != "" and not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", secret)):
            raise ValueError("Set ATTENDANCE_BRIDGE_TOKEN to a separate random 256-bit installation token")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", device_id):
            raise ValueError("Invalid bridge device ID")
        self.store, self._secret, self.device_id, self.clock = store, secret, device_id, clock
        self.stopped = threading.Event()
        with store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS cloud_pi_devices(
                id TEXT PRIMARY KEY, session_id TEXT NOT NULL, seen_at DOUBLE PRECISION NOT NULL,
                runtime_ready INTEGER NOT NULL, speaker_ready INTEGER NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS cloud_pi_jobs(
                id TEXT PRIMARY KEY, device_id TEXT NOT NULL, kind TEXT NOT NULL,
                status TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL,
                dispatch_by DOUBLE PRECISION NOT NULL, expires_at DOUBLE PRECISION NOT NULL,
                payload BYTEA, payload_sha256 TEXT NOT NULL, session_id TEXT,
                lease_hash TEXT, result_json TEXT)""")
            db.execute("CREATE INDEX IF NOT EXISTS cloud_pi_pending ON cloud_pi_jobs(device_id,status,created_at)")

    def authorized(self, authorization, device_id=None):
        if device_id is not None:
            return self.authorized_for(authorization, device_id)
        if self._device_tokens:
            return self.any_token_authorized(authorization)
        return bool(self._secret and isinstance(authorization, str) and hmac.compare_digest(authorization.encode("utf-8"), ("Bearer " + self._secret).encode("ascii")))

    def any_token_authorized(self, authorization):
        if not isinstance(authorization, str):
            return False
        auth_bytes = authorization.encode("utf-8")
        tokens = ([self._secret] if self._secret else []) + list(self._device_tokens.values())
        ok = False
        for tok in tokens:
            if hmac.compare_digest(auth_bytes, ("Bearer " + tok).encode("ascii")):
                ok = True
        return ok

    def authorized_for(self, authorization, device_id=None):
        if not isinstance(authorization, str):
            return False
        expected = self._device_tokens.get(device_id, self._secret) if isinstance(device_id, str) else self._secret
        if not expected:
            return False
        return hmac.compare_digest(authorization.encode("utf-8"), ("Bearer " + expected).encode("ascii"))

    def _cleanup(self, db):
        now = self.clock()
        db.execute("UPDATE cloud_pi_jobs SET status='failed',payload=NULL,result_json=? WHERE status IN('queued','leased') AND (expires_at<=? OR (status='queued' AND dispatch_by<=?))",
                   (packed({"status": "error", "reason": "pi_job_expired"}), now, now))
        db.execute("DELETE FROM cloud_pi_jobs WHERE expires_at<?", (now - 3600,))

    def _identity(self, value):
        if (not isinstance(value, dict) or value.get("device_id") != self.device_id
                or not isinstance(value.get("session_id"), str) or not _ID.fullmatch(value["session_id"])):
            raise AppError(403, "pi_identity", "This worker is not the configured classroom Pi")

    def register(self, value):
        self._identity(value)
        runtime = value.get("runtime")
        if (not isinstance(runtime, dict) or type(value.get("speaker_ready")) is not bool
                or type(runtime.get("available")) is not bool):
            raise AppError(422, "pi_status", "Invalid Pi readiness report")
        model_ok = (runtime["available"] is True and runtime.get("model_bundle_sha256") == MODEL_MANIFEST
                    and runtime.get("operating_rule_sha256") == RULE)
        with self.store.transaction() as db:
            self._cleanup(db)
            old = db.execute("SELECT * FROM cloud_pi_devices WHERE id=?", (self.device_id,)).fetchone()
            if old and old["session_id"] != value["session_id"] and old["seen_at"] > self.clock() - HEARTBEAT_SECONDS:
                raise AppError(409, "pi_already_connected", "Another worker session is still active; stop it and wait twenty seconds")
            db.execute("""INSERT INTO cloud_pi_devices VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                session_id=excluded.session_id,seen_at=excluded.seen_at,
                runtime_ready=excluded.runtime_ready,speaker_ready=excluded.speaker_ready""",
                       (self.device_id, value["session_id"], self.clock(), int(model_ok), int(value["speaker_ready"])))
        return {"registered": True, "server_time": self.clock(), "model_binding_valid": model_ok}

    def availability(self, kind, db=None):
        if db is None:
            with self.store.connection() as conn:
                row = conn.execute("SELECT * FROM cloud_pi_devices WHERE id=?", (self.device_id,)).fetchone()
        else:
            row = db.execute("SELECT * FROM cloud_pi_devices WHERE id=?", (self.device_id,)).fetchone()
        ready = bool(row and row["seen_at"] > self.clock() - HEARTBEAT_SECONDS
                     and row["runtime_ready"] and (kind == "infer" or row["speaker_ready"]))
        return {"available": ready, "state": "ready" if ready else "pi_disconnected_or_not_ready",
                "model_bundle_sha256": MODEL_MANIFEST, "operating_rule_sha256": RULE,
                "physical_playback_confirmed": False}

    def claim(self, identity):
        self._identity(identity)
        with self.store.transaction() as db:
            self._cleanup(db)
            device = db.execute("SELECT * FROM cloud_pi_devices WHERE id=?", (self.device_id,)).fetchone()
            if not device or device["session_id"] != identity["session_id"] or device["seen_at"] <= self.clock() - HEARTBEAT_SECONDS:
                raise AppError(409, "pi_session", "Register this Pi worker again")
            if not device["runtime_ready"]:
                return None
            row = db.execute("""SELECT * FROM cloud_pi_jobs WHERE device_id=? AND status='queued'
                AND (kind='infer' OR ?=1) ORDER BY CASE WHEN kind='playback' THEN 0 ELSE 1 END,created_at,id LIMIT 1""",
                             (self.device_id, device["speaker_ready"])).fetchone()
            if row is None:
                return None
            lease = secrets.token_urlsafe(32)
            db.execute("UPDATE cloud_pi_jobs SET status='leased',session_id=?,lease_hash=? WHERE id=? AND status='queued'",
                       (identity["session_id"], hashlib.sha256(lease.encode()).hexdigest(), row["id"]))
            audio = bytes(row["payload"])
            return {"job_id": row["id"], "kind": row["kind"], "lease": lease,
                    "expires_at": row["expires_at"], "dispatch_by": row["dispatch_by"],
                    "server_time": self.clock(), "wav_sha256": row["payload_sha256"],
                    "wav_b64": base64.b64encode(audio).decode("ascii")}

    def complete(self, value):
        self._identity(value)
        job_id, lease, result = value.get("job_id"), value.get("lease"), value.get("result")
        if not isinstance(job_id, str) or not _ID.fullmatch(job_id) or not isinstance(lease, str) or len(lease) > 128 or not isinstance(result, dict):
            raise AppError(422, "pi_result", "Invalid Pi job result")
        try:
            encoded = packed(result)
        except (TypeError, ValueError):
            raise AppError(422, "pi_result", "Invalid Pi job result") from None
        if len(encoded.encode()) > 16384:
            raise AppError(413, "pi_result", "Pi result exceeds the transport limit")
        with self.store.transaction() as db:
            self._cleanup(db)
            row = db.execute("SELECT * FROM cloud_pi_jobs WHERE id=? AND device_id=?", (job_id, self.device_id)).fetchone()
            if (not row or row["session_id"] != value["session_id"] or not row["lease_hash"]
                    or not hmac.compare_digest(row["lease_hash"], hashlib.sha256(lease.encode()).hexdigest())
                    or value.get("wav_sha256") != row["payload_sha256"]):
                raise AppError(403, "pi_lease", "This result is not bound to the assigned audio job")
            if row["status"] == "completed":
                if row["result_json"] != encoded:
                    raise AppError(409, "pi_result_changed", "A completed job cannot be replaced")
                return {"received": True, "duplicate": True}
            if row["status"] != "leased" or row["expires_at"] <= self.clock():
                raise AppError(409, "pi_expired", "The audio job has expired")
            if row["kind"] == "infer":
                if (result.get("model_bundle_sha256") != MODEL_MANIFEST or result.get("operating_rule_sha256") != RULE
                        or result.get("status") not in {"decoded", "incomplete", "ambiguous", "unavailable", "error"}):
                    raise AppError(422, "pi_model_binding", "Result does not identify the selected model and rule")
                if result["status"] == "decoded":
                    score, prediction, metadata = result.get("min_score_raw"), result.get("predicted_code"), result.get("metadata")
                    if (type(score) not in (int, float) or not math.isfinite(score) or not 0 <= score <= 1
                            or (prediction is not None and (not isinstance(prediction, str) or not re.fullmatch(r"[0-9]{4}", prediction)))
                            or not isinstance(metadata, dict) or metadata.get("expected_code_received") is not False):
                        raise AppError(422, "pi_decoding", "Invalid blind decoding output")
            elif result.get("status") not in {"completed", "error"} or result.get("physical_playback_confirmed") is not False:
                raise AppError(422, "pi_playback", "Invalid playback acknowledgement")
            db.execute("UPDATE cloud_pi_jobs SET status='completed',result_json=?,payload=NULL WHERE id=?", (encoded, job_id))
        return {"received": True, "duplicate": False}

    def dispatch(self, kind, audio):
        if kind not in {"infer", "playback"} or not isinstance(audio, bytes) or not 44 <= len(audio) <= MAX_WAV:
            raise ValueError("Invalid bounded audio job")
        if not self.availability(kind)["available"]:
            raise AppError(503, "pi_unavailable", "The classroom Pi is disconnected or not ready")
        job_id, now = uuid.uuid4().hex, self.clock()
        expires, dispatch_by = now + (22 if kind == "playback" else 45), now + (5 if kind == "playback" else 15)
        with self.store.transaction() as db:
            self._cleanup(db)
            if db.execute("SELECT COUNT(*) FROM cloud_pi_jobs WHERE status IN('queued','leased')").fetchone()[0] >= 4:
                raise AppError(503, "pi_busy", "The classroom Pi job queue is busy")
            db.execute("INSERT INTO cloud_pi_jobs VALUES(?,?,?,'queued',?,?,?,?,?,NULL,NULL,NULL)",
                       (job_id, self.device_id, kind, now, dispatch_by, expires, audio, hashlib.sha256(audio).hexdigest()))
        # Audio results are awaited by an existing background capture worker;
        # playback remains below the Heroku router's request timeout.
        until = time.monotonic() + (23 if kind == "playback" else 46)
        while not self.stopped.is_set() and time.monotonic() < until:
            with self.store.transaction() as db:
                self._cleanup(db)
                row = db.execute("SELECT status,result_json FROM cloud_pi_jobs WHERE id=?", (job_id,)).fetchone()
            if row and row["status"] == "completed":
                return json.loads(row["result_json"])
            if not row or row["status"] == "failed":
                break
            self.stopped.wait(.2)
        raise AppError(503, "pi_job_failed", "The Pi did not finish this job in time; playback is not retried")


class RemoteRuntime:
    def __init__(self, bridge):
        self.bridge = bridge

    def availability(self, db=None):
        return self.bridge.availability("infer", db=db)

    def process(self, wav_bytes):
        # No expected digit, account ID or lesson code is sent to the AI worker.
        return self.bridge.dispatch("infer", wav_bytes)

    def close(self):
        self.bridge.stopped.set()


class RemotePlayer:
    def __init__(self, bridge):
        self.bridge = bridge

    def availability(self, db=None):
        return self.bridge.availability("playback", db=db)

    def play(self, wav_bytes):
        result = self.bridge.dispatch("playback", wav_bytes)
        if result.get("status") != "completed":
            raise AppError(503, "pi_playback_failed", "Pi playback failed; prepare a new round")
        return result
