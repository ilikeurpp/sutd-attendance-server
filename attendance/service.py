from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, time as datetime_time, timedelta, timezone
import hmac
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import struct
import threading
import time
import uuid

from .config import AppConfig
from .db import Store
from .security import (AppError, BoundedPasswords, RateLimits, b64encode, canonical, checked_reason,
                       checked_text, digest, email_address, login_name as normalize_login_name, public_key, token, verify_proof)


FLAGS = {"automatic_verification_enabled": False, "audio_capture_enabled": False}
SIGNAL = {"cue_seconds": 0.2, "guard_seconds": 0.5, "crop_seconds": 7.5, "broadcast_seconds": 8.2,
          "cue_start_hz": 1000, "cue_end_hz": 4500}
CAPTURE_RATES = (32000, 44100, 48000)
CAPTURE_MAX_BYTES = 1152044
CAPTURE_ADMISSION_SECONDS = 40
_RUNTIME_LOG = logging.getLogger("attendance.runtime")
_ATTENDANCE_DATE_ZONE = timezone(timedelta(hours=8))
_ATTENDANCE_HISTORY_LIMIT = 200
_ATTENDANCE_ATTEMPTS = (
    "SELECT a.id,a.user_id,a.status,a.created_at,a.completed_at,a.manual_json,a.received_at,a.result_json,r.lesson_id "
    "FROM capture_attempts a JOIN capture_rounds r ON r.id=a.round_id"
)
_ATTENDANCE_EVIDENCE = "(a.received_at IS NOT NULL OR a.status='verified' OR a.manual_json IS NOT NULL)"
_ATTENDANCE_MEMBERS = (
    "SELECT student_id FROM enrolments WHERE class_id=? "
    "UNION SELECT student_id FROM attendance_decisions WHERE lesson_id=? "
    "UNION SELECT a.user_id FROM capture_attempts a JOIN capture_rounds r ON r.id=a.round_id "
    f"WHERE r.lesson_id=? AND {_ATTENDANCE_EVIDENCE}"
)


def _runtime_diagnostic_code(reason):
    """Map private adapter errors to fixed codes; never log exception text/paths."""
    if not isinstance(reason, str):
        return "adapter_missing"
    guards = (
        ("ValueError: Independent manifest SHA mismatch", "manifest_hash_mismatch"),
        ("ValueError: Unsupported model/runtime contract", "runtime_contract_mismatch"),
        ("ValueError: Runtime member hash/size mismatch:", "runtime_member_integrity_mismatch"),
        ("ValueError: Missing or escaped bundle member", "runtime_member_missing"),
        ("ValueError: Executing adapter differs", "adapter_integrity_mismatch"),
        ("ValueError: Fixed runtime input/policy mismatch", "runtime_policy_mismatch"),
        ("ValueError: Runtime package version mismatch:", "runtime_package_version_mismatch"),
        ("ValueError: Require a supported CPython", "python_version_unsupported"),
        ("ValueError: Loaded ONNX graph has a different", "graph_contract_mismatch"),
        ("ValueError: Signal module loaded a different", "signal_contract_mismatch"),
    )
    for prefix, code in guards:
        if reason.startswith(prefix):
            return code
    return {
        "FileNotFoundError": "runtime_file_missing",
        "ModuleNotFoundError": "runtime_dependency_missing",
        "PackageNotFoundError": "runtime_dependency_missing",
        "ImportError": "runtime_dependency_import_failed",
        "OSError": "runtime_os_error",
        "ValueError": "runtime_validation_failed",
        "RuntimeError": "runtime_initialization_failed",
    }.get(reason.partition(":")[0], "runtime_unavailable")


class AccountSwitchLocked(AppError):
    def __init__(self, lock, now):
        super().__init__(409, "account_switch_locked", "This browser is temporarily locked to another account; wait for the account-switch timer")
        self.account_switch_lock = lock
        self.retry_after_seconds = max(1, math.ceil(lock["locked_until"] - now))


@dataclass(frozen=True)
class Principal:
    user: dict
    session_id: str
    browser_id: str
    expires_at: float


class AuthService:
    def __init__(self, config: AppConfig, clock=None, *, revoke_on_start=True, capture_runtime=None, playback_builder=None, hub_player=None, mail_sender=None):
        self.config = config
        self.capture_runtime = capture_runtime
        self.hub_player = hub_player
        self.playback_builder = playback_builder
        self._worker_stop = threading.Event()
        self._worker_thread = None
        self._processing_lock = threading.Lock()
        self._runtime_diagnostic_lock = threading.Lock()
        self._last_runtime_diagnostic = None
        self._cleanup_lock = threading.Lock()
        self._last_cleanup_check = -1e18
        if clock is None:
            utc_anchor, monotonic_anchor = time.time(), time.monotonic()
            self.clock = lambda: utc_anchor + (time.monotonic() - monotonic_anchor)
        else:
            self.clock = clock
        self.store = Store(config)
        self.passwords = BoundedPasswords()
        self.rates = RateLimits()
        self.dummy_hash = self.passwords.hash("unavailable-" + token())
        from .password_email import PasswordRecovery
        self.password_recovery = PasswordRecovery(self, mail_sender)
        self._migrate_invitation_lifetimes()
        if revoke_on_start:
            with self.store.transaction() as db:
                db.execute("UPDATE sessions SET revoked_at=? WHERE revoked_at IS NULL", (self.now(),))
                db.execute("DELETE FROM challenges")
                db.execute("UPDATE capture_attempts SET status='queued',lease_token=NULL,lease_until=NULL WHERE status='processing'")
                db.execute("DELETE FROM capture_result_proofs")
                self._cleanup(db)

    def now(self):
        return float(self.clock())

    def _migrate_invitation_lifetimes(self):
        # Zero means no time expiry, without rewriting the legacy NOT NULL
        # column. Convert only invitations that are still valid at upgrade;
        # never revive an already expired, used or invalidated legacy secret.
        with self.store.transaction() as db:
            now = self.now()
            db.execute("UPDATE invitations SET consumed_at=? WHERE consumed_at IS NULL AND expires_at>0 AND (expires_at<=? OR NOT EXISTS(SELECT 1 FROM users u WHERE u.id=invitations.user_id AND u.active=1 AND u.key_fingerprint IS NULL AND u.generation=invitations.generation))", (now, now))
            db.execute("UPDATE invitations SET expires_at=0 WHERE consumed_at IS NULL AND expires_at>?", (now,))

    @staticmethod
    def user_view(row):
        return {"id": row["id"], "login_name": row["login_name"], "display_name": row["display_name"],
                "email": row["login_name"] if "@" in row["login_name"] else None,
                "role": row["role"], "active": bool(row["active"]),
                "credential_enrolled": bool(row["key_fingerprint"]), "credential_generation": row["generation"]}

    def _cleanup(self, db):
        now = self.now()
        self._capture_cleanup(db)
        db.execute("DELETE FROM challenges WHERE expires_at<=?", (now,))
        db.execute("UPDATE invitations SET consumed_at=? WHERE consumed_at IS NULL AND expires_at>0 AND expires_at<=?", (now, now))
        # Keep naturally expired sessions briefly for already-received uploads
        # awaiting admission; their expiry still prevents every new action.
        db.execute("DELETE FROM sessions WHERE revoked_at IS NOT NULL OR (expires_at<=? AND NOT EXISTS(SELECT 1 FROM capture_attempts a WHERE a.session_id=sessions.token_hash AND a.received_at IS NULL AND a.status IN('reserved','incomplete') AND a.proof_expires_at+?>=?))",
                   (now, CAPTURE_ADMISSION_SECONDS, now))
        db.execute("DELETE FROM browser_cooldowns WHERE locked_until<=?", (now,))
        db.execute("DELETE FROM browser_locks WHERE lesson_id IN(SELECT id FROM lessons WHERE state='closed' AND closed_at<?)", (now - 7 * 86400,))
        db.execute("DELETE FROM browsers WHERE expires_at<=? AND NOT EXISTS(SELECT 1 FROM browser_locks WHERE browser_id=browsers.id) AND NOT EXISTS(SELECT 1 FROM browser_cooldowns WHERE browser_id=browsers.id) AND NOT EXISTS(SELECT 1 FROM sessions WHERE browser_id=browsers.id) AND NOT EXISTS(SELECT 1 FROM challenges WHERE browser_id=browsers.id)", (now,))

    def _switch_lock(self, db, browser_id):
        # Old staff cooldown rows never constrain students after this policy
        # update. Student rows remain intact while staff use the same browser.
        row = db.execute("SELECT u.login_name,c.locked_until FROM browser_cooldowns c JOIN users u ON u.id=c.user_id WHERE c.browser_id=? AND c.locked_until>? AND u.role='student'", (browser_id, self.now())).fetchone()
        return {"login_name": row["login_name"], "locked_until": row["locked_until"]} if row else None

    def _check_switch(self, db, browser_id, name):
        target = db.execute("SELECT role FROM users WHERE login_name=?", (name,)).fetchone()
        if target and target["role"] in {"admin", "lecturer"}:
            return None
        lock = self._switch_lock(db, browser_id)
        if lock and lock["login_name"] != name:
            raise AccountSwitchLocked(lock, self.now())
        return lock

    def _claim_switch(self, db, browser_id, user):
        if user["role"] != "student":
            return None
        current = self._check_switch(db, browser_id, user["login_name"])
        if current:
            return current
        now = self.now()
        until = now + self.config.account_switch_seconds
        db.execute("INSERT INTO browser_cooldowns VALUES(?,?,?,?) ON CONFLICT(browser_id) DO UPDATE SET user_id=excluded.user_id,claimed_at=excluded.claimed_at,locked_until=excluded.locked_until",
                   (browser_id, user["id"], now, until))
        return {"login_name": user["login_name"], "locked_until": until}

    def _audit(self, db, actor, action, target, reason):
        db.execute("INSERT INTO audit(actor_id,action,target_id,reason,created_at) VALUES(?,?,?,?,?)",
                   (actor, action, target, checked_reason(reason), self.now()))

    def _user(self, db, user_id):
        row = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if row is None:
            raise AppError(404, "not_found", "Account was not found")
        return row

    def _authorized(self, db, actor: Principal, roles=None):
        row = db.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.browser_id=? AND s.revoked_at IS NULL AND s.expires_at>? AND u.active=1 AND s.generation=u.generation",
                         (actor.session_id, actor.browser_id, self.now())).fetchone()
        if row is None:
            raise AppError(401, "authentication_required", "Log in using your registered browser")
        if roles and row["role"] not in roles:
            raise AppError(403, "forbidden", "This account cannot perform that action")
        return row

    def _ensure_demo_lecturer(self, db):
        preferred = os.environ.get("ATTENDANCE_DEMO_LECTURER_EMAIL", "").strip().lower()
        if preferred:
            row = db.execute("SELECT * FROM users WHERE login_name=? AND role='lecturer' AND active=1", (preferred,)).fetchone()
            if row is not None:
                return row
        row = db.execute("SELECT * FROM users WHERE role='lecturer' AND active=1 ORDER BY created_at,id LIMIT 1").fetchone()
        if row is not None:
            return row

        now = self.now()
        lecturer_id = uuid.uuid4().hex
        db.execute(
            "INSERT INTO users(id,login_name,display_name,role,active,password_hash,generation,created_at,updated_at) VALUES(?,?,?,'lecturer',1,?,1,?,?)",
            (lecturer_id, "lecturer@demo.local", "Demo Lecturer", self.dummy_hash, now, now),
        )
        demo_students = [
            ("alex.tan@demo.local", "Alex Tan"),
            ("priya.nair@demo.local", "Priya Nair"),
            ("mei.wong@demo.local", "Mei Ling Wong"),
            ("daniel.lim@demo.local", "Daniel Lim"),
            ("rohan.patel@demo.local", "Rohan Patel"),
        ]
        student_ids = []
        for email, name in demo_students:
            existing = db.execute("SELECT id,role,active FROM users WHERE login_name=?", (email,)).fetchone()
            if existing is not None:
                if existing["role"] == "student" and existing["active"]:
                    student_ids.append(existing["id"])
                continue
            sid = uuid.uuid4().hex
            db.execute(
                "INSERT INTO users(id,login_name,display_name,role,active,password_hash,generation,created_at,updated_at) VALUES(?,?,?,'student',1,?,1,?,?)",
                (sid, email, name, self.dummy_hash, now, now),
            )
            student_ids.append(sid)

        class_one_id = uuid.uuid4().hex
        class_two_id = uuid.uuid4().hex
        db.execute("INSERT INTO classes VALUES(?,?,?)", (class_one_id, "CS101 Introduction to Computing", lecturer_id))
        db.execute("INSERT INTO classes VALUES(?,?,?)", (class_two_id, "AI204 Embedded Systems", lecturer_id))
        for sid in student_ids:
            db.execute("INSERT OR IGNORE INTO enrolments VALUES(?,?)", (class_one_id, sid))
            db.execute("INSERT OR IGNORE INTO enrolments VALUES(?,?)", (class_two_id, sid))

        open_lesson_id = uuid.uuid4().hex
        closed_lesson_id = uuid.uuid4().hex
        closed_at = now - 7200
        db.execute(
            "INSERT INTO lessons VALUES(?,?,?,'open',?,NULL,?)",
            (open_lesson_id, class_one_id, "Week 8 Lecture", now - 300, lecturer_id),
        )
        db.execute(
            "INSERT INTO lessons VALUES(?,?,?,'closed',?,?,?)",
            (closed_lesson_id, class_one_id, "Week 7 Lecture", closed_at - 3600, closed_at, lecturer_id),
        )
        db.execute("INSERT INTO lesson_attendance_snapshots(lesson_id) VALUES(?)", (closed_lesson_id,))
        for sid in student_ids:
            db.execute("INSERT INTO lesson_attendance_roster(lesson_id,student_id) VALUES(?,?)", (closed_lesson_id, sid))

        if len(student_ids) >= 5:
            closed_round_id = uuid.uuid4().hex
            db.execute(
                "INSERT INTO capture_rounds(id,lesson_id,private_code,state,created_at,expires_at,started_at,upload_deadline,playback_claimed_at,playback_mode,created_by) VALUES(?,?,?,'closed',?,?,?,?,?,?,?)",
                (closed_round_id, closed_lesson_id, "4819", closed_at - 3000, closed_at - 2700, closed_at - 2950, closed_at - 2500, closed_at - 2945, "pi_alsa", lecturer_id),
            )
            for idx in (0, 1):
                db.execute(
                    "INSERT INTO capture_attempts(id,round_id,user_id,browser_id,generation,session_id,status,received_at,result_json,created_at,completed_at) VALUES(?,?,?,?,?,?,'verified',?,?,?,?)",
                    (uuid.uuid4().hex, closed_round_id, student_ids[idx], "demo-browser", 1, "demo-session", closed_at - 2900,
                     '{"status":"verified","min_score_raw":0.94}', closed_at - 2940, closed_at - 2895),
                )
            db.execute(
                "INSERT INTO capture_attempts(id,round_id,user_id,browser_id,generation,session_id,status,received_at,result_json,created_at,completed_at) VALUES(?,?,?,?,?,?,'not_verified',?,?,?,?)",
                (uuid.uuid4().hex, closed_round_id, student_ids[2], "demo-browser", 1, "demo-session", closed_at - 2890,
                 '{"status":"not_verified","reason":"Distance more than 200m","backend_decision_rule":{"geofence_reason":"Distance more than 200m"}}',
                 closed_at - 2940, closed_at - 2885),
            )
            db.execute(
                "INSERT INTO attendance_review_requests(lesson_id,student_id,requested_at,resolved_at) VALUES(?,?,?,NULL)",
                (closed_lesson_id, student_ids[2], closed_at + 120),
            )
            db.execute(
                "INSERT INTO audit(actor_id,action,target_id,reason,created_at) VALUES(?,?,?,?,?)",
                (student_ids[2], "request_attendance_review", closed_lesson_id, "GPS drifted indoors; seated in front row", closed_at + 120),
            )
            db.execute(
                "INSERT INTO attendance_decisions(lesson_id,student_id,present,reason,actor_id,recorded_at) VALUES(?,?,?,?,?,?)",
                (closed_lesson_id, student_ids[3], 1, "Approved medical excuse", lecturer_id, closed_at + 300),
            )

        self._audit(db, lecturer_id, "demo_seed", lecturer_id, "Initialized demo lecturer workspace")
        return self._user(db, lecturer_id)

    def bootstrap(self, browser_token=None, csrf_token=None, session_token=None):
        now = self.now()
        cookies_extra = {}
        with self.store.transaction() as db:
            self._cleanup(db)
            browser = db.execute("SELECT * FROM browsers WHERE id=? AND expires_at>?", (digest(browser_token or ""), now)).fetchone()
            if browser is None or not csrf_token or not hmac.compare_digest(browser["csrf_hash"], digest(csrf_token)):
                if db.execute("SELECT COUNT(*) FROM browsers").fetchone()[0] >= 10000:
                    raise AppError(503, "context_capacity", "Browser setup is busy; contact the operator")
                browser_token, csrf_token = token(), token()
                browser_id = digest(browser_token)
                db.execute("INSERT INTO browsers VALUES(?,?,?)", (browser_id, digest(csrf_token), now + self.config.browser_seconds))
            else:
                browser_id = browser["id"]
                db.execute("UPDATE browsers SET expires_at=? WHERE id=?", (now + self.config.browser_seconds, browser_id))

            row = None
            if isinstance(session_token, str) and len(session_token) == 43:
                row = db.execute(
                    "SELECT u.*,s.token_hash AS session_id,s.expires_at AS session_expires FROM sessions s JOIN users u ON u.id=s.user_id "
                    "WHERE s.token_hash=? AND s.browser_id=? AND s.revoked_at IS NULL AND s.expires_at>? AND u.active=1 AND s.generation=u.generation",
                    (digest(session_token), browser_id, now),
                ).fetchone()
            if row is not None and row["role"] == "lecturer" and row["session_expires"] - now > 300:
                actor = Principal(dict(row), row["session_id"], browser_id, row["session_expires"])
            else:
                lecturer = self._ensure_demo_lecturer(db)
                db.execute("UPDATE sessions SET revoked_at=? WHERE browser_id=? AND revoked_at IS NULL", (now, browser_id))
                raw_session = token()
                expires = now + self.config.session_seconds
                db.execute(
                    "INSERT INTO sessions VALUES(?,?,?,?,?,?,NULL)",
                    (digest(raw_session), lecturer["id"], browser_id, lecturer["generation"], now, expires),
                )
                actor = Principal(dict(lecturer), digest(raw_session), browser_id, expires)
                cookies_extra["session"] = raw_session
            switch_lock = None
        response = {"mode": "m2_capture" if self._capture_active() else "m1_foundation", **self.features(), "origin": self.config.origin,
                    "demo_lecturer_only": True,
                    "email_login_enabled": False, "password_change_enabled": False,
                    "email_change_enabled": False, "invitation_expires": False,
                    "account_switch_students_only": True,
                    "account_switch_applies": False,
                    "password_reset_email_enabled": False,
                    "key_namespace": "acoustic-attendance-v1", "csrf_token": csrf_token, "server_time": now,
                    "user": self.user_view(actor.user),
                    "session_expires_at": actor.expires_at,
                    "account_switch_lock": switch_lock}
        return response, {"browser": browser_token, "csrf": csrf_token, **cookies_extra}

    def context(self, browser_token, csrf_cookie=None, csrf_header=None, *, mutation=False):
        if not isinstance(browser_token, str) or len(browser_token) != 43:
            raise AppError(403, "browser_context_required", "Open this portal before signing in")
        with self.store.connection() as db:
            row = db.execute("SELECT * FROM browsers WHERE id=? AND expires_at>?", (digest(browser_token), self.now())).fetchone()
        if row is None:
            raise AppError(403, "browser_context_required", "Refresh this portal before signing in")
        if mutation and (not isinstance(csrf_cookie, str) or not isinstance(csrf_header, str)
                         or not hmac.compare_digest(digest(csrf_cookie), digest(csrf_header))
                         or not hmac.compare_digest(row["csrf_hash"], digest(csrf_header))):
            raise AppError(403, "request_protection", "Refresh the page and try again")
        return dict(row)

    def principal(self, session_token, context, *, required=True):
        row = None
        if isinstance(session_token, str) and len(session_token) == 43:
            with self.store.connection() as db:
                row = db.execute("SELECT u.*,s.token_hash AS session_id,s.expires_at AS session_expires FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.browser_id=? AND s.revoked_at IS NULL AND s.expires_at>? AND u.active=1 AND s.generation=u.generation",
                                 (digest(session_token), context["id"], self.now())).fetchone()
        if row is None:
            if required:
                raise AppError(401, "authentication_required", "Log in using your registered browser")
            return None
        return Principal(dict(row), row["session_id"], context["id"], row["session_expires"])

    def me(self, actor):
        with self.store.connection() as db:
            user = self._authorized(db, actor)
            switch_lock = self._switch_lock(db, actor.browser_id) if user["role"] == "student" else None
            feats = self.features(db=db)
        return {"user": self.user_view(user), "expires_at": actor.expires_at, "server_time": self.now(),
                "account_switch_lock": switch_lock, "account_switch_students_only": True,
                "account_switch_applies": user["role"] == "student",
                "mode": "m2_capture" if self._capture_active() else "m1_foundation", **feats}

    def _invitation(self, db, user_id):
        user = self._user(db, user_id)
        if not user["active"] or user["key_fingerprint"]:
            raise AppError(409, "enrollment_state", "An active unregistered account is required; use administrator device reset for replacement")
        db.execute("DELETE FROM invitations WHERE user_id=?", (user_id,))
        db.execute("DELETE FROM challenges WHERE user_id=? AND action='enrollment'", (user_id,))
        raw = token()
        db.execute("INSERT INTO invitations VALUES(?,?,?,0,NULL)", (digest(raw), user_id, user["generation"]))
        return {"token": raw, "expires_at": None, "single_use": True, "login_name": user["login_name"]}

    def bootstrap_admin(self, login_name, password, display_name="Administrator"):
        name = email_address(login_name)
        label = checked_text(display_name, "Display name", 100)
        password_hash = self.passwords.hash(password)
        with self.store.transaction() as db:
            if db.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
                raise AppError(409, "administrator_exists", "An administrator already exists; use the supervised recovery command")
            user_id = uuid.uuid4().hex
            try:
                db.execute("INSERT INTO users(id,login_name,display_name,role,password_hash,created_at,updated_at) VALUES(?,?,?,'admin',?,?,?)",
                           (user_id, name, label, password_hash, self.now(), self.now()))
            except sqlite3.IntegrityError as exc:
                raise AppError(409, "account_conflict", "That login name already exists") from exc
            invitation = self._invitation(db, user_id)
            self._audit(db, None, "bootstrap_admin", user_id, "Trusted local administrator bootstrap")
            return {"user": self.user_view(self._user(db, user_id)), "invitation": invitation}

    def challenge(self, context, data, actor=None):
        action = data["action"]
        if action not in {"enrollment", "login", "reauthenticate"}:
            raise AppError(422, "invalid_action", "Unsupported authentication action")
        name = normalize_login_name(data["login_name"])
        lesson_id = data.get("lesson_id")
        self.rates.check("challenge:" + context["id"], 30, self.now())
        with self.store.transaction() as db:
            self._cleanup(db)
            self._check_switch(db, context["id"], name)
            if db.execute("SELECT COUNT(*) FROM challenges").fetchone()[0] >= 2048 or db.execute("SELECT COUNT(*) FROM challenges WHERE browser_id=?", (context["id"],)).fetchone()[0] >= 16:
                raise AppError(429, "challenge_capacity", "Too many pending authentication requests; retry shortly")
            user = db.execute("SELECT * FROM users WHERE login_name=?", (name,)).fetchone()
            invitation = None
            jwk = None
            fingerprint = digest("unregistered-key|" + name)
            if action == "enrollment":
                invitation = db.execute("SELECT * FROM invitations WHERE token_hash=? AND consumed_at IS NULL AND (expires_at=0 OR expires_at>?)", (digest(data.get("invitation_token") or ""), self.now())).fetchone()
                if not user or not invitation or invitation["user_id"] != user["id"] or invitation["generation"] != user["generation"] or not user["active"] or user["key_fingerprint"]:
                    raise AppError(401, "enrollment_failed", "Enrollment invitation is invalid, used or unavailable")
                jwk, fingerprint = public_key(data.get("public_jwk"))
            elif user and user["active"] and user["key_jwk"]:
                jwk, fingerprint = public_key(json.loads(user["key_jwk"]))
            if action == "reauthenticate":
                if actor is None:
                    raise AppError(401, "authentication_required", "Log in again if your session has expired")
                current = self._authorized(db, actor)
                if current["login_name"] != name:
                    raise AppError(403, "same_account_required", "Reauthenticate the same account")
            raw = token()
            expiry = self.now() + self.config.challenge_seconds
            generation = user["generation"] if user else 1
            payload = {"protocol": "attendance-auth-v1", "action": action, "nonce": raw,
                       "canonical_login_name": user["login_name"] if user else name,
                       "origin": self.config.origin, "browser_id": context["id"],
                       "account_id": user["id"] if user else digest("unavailable-account|" + name)[:32],
                       "credential_generation": generation, "public_key_fingerprint": fingerprint,
                       "lesson_id": lesson_id, "expires_at": expiry}
            if invitation is not None:
                payload["invitation_hash"] = invitation["token_hash"]
            encoded = canonical(payload)
            db.execute("INSERT INTO challenges VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL)",
                       (digest(raw), user["id"] if user else None, name, action, context["id"], generation,
                        lesson_id, json.dumps(jwk) if jwk else None, fingerprint, encoded, expiry))
        return {"challenge_id": raw, "payload_b64": b64encode(encoded), "expires_at": expiry, "action": action,
                "canonical_login_name": user["login_name"] if user else name}

    def _consume(self, context, data, action):
        name = normalize_login_name(data["login_name"])
        with self.store.transaction() as db:
            row = db.execute("SELECT * FROM challenges WHERE token_hash=?", (digest(data["challenge_id"]),)).fetchone()
            if row is None or row["consumed_at"] is not None or row["expires_at"] <= self.now() or row["browser_id"] != context["id"] or row["login_name"] != name or row["action"] != action:
                raise AppError(401, "authentication_failed", "Password, registered browser or authentication request was not accepted")
            consumed = self.now()
            db.execute("UPDATE challenges SET consumed_at=? WHERE token_hash=? AND consumed_at IS NULL", (consumed, row["token_hash"]))
            result = dict(row)
            result["consumed_at"] = consumed
        return result

    def _proof_still_current(self, db, challenge):
        row = db.execute("SELECT * FROM challenges WHERE token_hash=?", (challenge["token_hash"],)).fetchone()
        if not row or row["consumed_at"] != challenge["consumed_at"] or row["expires_at"] <= self.now():
            raise AppError(401, "authentication_failed", "Authentication request is no longer valid")

    def _login_failed(self, failure_key):
        self.rates.failed(failure_key, self.now())
        raise AppError(401, "authentication_failed", "Password, registered browser or authentication request was not accepted")

    def authenticate(self, context, data, ip, session_token=None, *, reauthenticate=False, hash_deadline=None):
        name = normalize_login_name(data["login_name"])
        with self.store.connection() as db:
            self._check_switch(db, context["id"], name)
        failure_key = "failed:" + digest(name + "|" + context["id"])
        self.rates.check(failure_key, 5, self.now(), record=False)
        self.rates.check("login-ip:" + ip, 300, self.now())
        action = "reauthenticate" if reauthenticate else "login"
        challenge = self._consume(context, data, action)
        with self.store.connection() as db:
            user = db.execute("SELECT * FROM users WHERE login_name=?", (name,)).fetchone()
        password_ok = self.passwords.verify(user["password_hash"] if user else self.dummy_hash, data["password"], deadline=hash_deadline)
        proof_ok = verify_proof(json.loads(challenge["public_jwk"]) if challenge["public_jwk"] else None,
                                challenge["payload"], data["signature"])
        if not password_ok or not proof_ok or not user or not user["active"] or not user["key_fingerprint"]:
            self._login_failed(failure_key)
        try:
            with self.store.transaction() as db:
                self._proof_still_current(db, challenge)
                current = self._user(db, user["id"])
                if not current["active"] or current["generation"] != challenge["generation"] or current["key_fingerprint"] != challenge["fingerprint"] or current["password_hash"] != user["password_hash"]:
                    raise AppError(401, "authentication_failed", "Authentication request is no longer valid")
                self._check_switch(db, context["id"], current["login_name"])
                existing = db.execute("SELECT s.*,u.active,u.generation AS current_generation FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.browser_id=? AND s.revoked_at IS NULL AND s.expires_at>? AND s.generation=u.generation AND u.active=1",
                                      (digest(session_token or ""), context["id"], self.now())).fetchone()
                if reauthenticate and (not existing or existing["user_id"] != current["id"]):
                    raise AppError(401, "same_account_required", "Reauthenticate the current account or log in again after expiry")
                if challenge["lesson_id"]:
                    self._enter(db, current, context["id"], challenge["lesson_id"])
                switch_lock = self._claim_switch(db, context["id"], current)
                browser_session = db.execute("SELECT s.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.browser_id=? AND s.user_id=? AND s.revoked_at IS NULL AND s.expires_at>? AND s.generation=u.generation AND u.active=1 ORDER BY s.created_at LIMIT 1",
                                             (context["id"], current["id"], self.now())).fetchone()
                if existing and existing["user_id"] == current["id"] and not reauthenticate:
                    raw, expires = session_token, existing["expires_at"]
                else:
                    now = self.now()
                    db.execute("UPDATE sessions SET revoked_at=? WHERE browser_id=? AND revoked_at IS NULL", (now, context["id"]))
                    expires = browser_session["expires_at"] if browser_session and not reauthenticate else now + self.config.session_seconds
                    raw = token()
                    db.execute("INSERT INTO sessions VALUES(?,?,?,?,?,?,NULL)", (digest(raw), current["id"], context["id"], current["generation"], now, expires))
                self._audit(db, current["id"], action, current["id"], "Successful password and registered-browser authentication")
                return {"user": self.user_view(current), "expires_at": expires, "server_time": self.now(),
                        "account_switch_lock": switch_lock}, raw
        except AppError as exc:
            if exc.status == 401:
                self.rates.failed(failure_key, self.now())
            raise

    def complete_enrollment(self, context, data, ip, *, hash_deadline=None):
        name = normalize_login_name(data["login_name"])
        with self.store.connection() as db:
            self._check_switch(db, context["id"], name)
        failure_key = "failed:" + digest(name + "|" + context["id"])
        self.rates.check(failure_key, 5, self.now(), record=False)
        self.rates.check("login-ip:" + ip, 300, self.now())
        challenge = self._consume(context, data, "enrollment")
        invitation_hash = digest(data["invitation_token"])
        bound_invitation = json.loads(challenge["payload"]).get("invitation_hash")
        normalized, fingerprint = public_key(data["public_jwk"])
        with self.store.connection() as db:
            user = db.execute("SELECT * FROM users WHERE login_name=?", (name,)).fetchone()
        password_ok = self.passwords.verify(user["password_hash"] if user else self.dummy_hash, data["password"], deadline=hash_deadline)
        proof_ok = (isinstance(bound_invitation, str)
                    and hmac.compare_digest(bound_invitation, invitation_hash)
                    and fingerprint == challenge["fingerprint"]
                    and verify_proof(normalized, challenge["payload"], data["signature"]))
        if not password_ok or not proof_ok or not user:
            self.rates.failed(failure_key, self.now())
            raise AppError(401, "enrollment_failed", "Enrollment credentials or browser proof were not accepted")
        try:
            with self.store.transaction() as db:
                self._proof_still_current(db, challenge)
                current = self._user(db, user["id"])
                invitation = db.execute("SELECT * FROM invitations WHERE token_hash=? AND consumed_at IS NULL AND (expires_at=0 OR expires_at>?)", (invitation_hash, self.now())).fetchone()
                if not invitation or invitation["user_id"] != current["id"] or invitation["generation"] != current["generation"] or current["generation"] != challenge["generation"] or not current["active"] or current["key_fingerprint"] or current["password_hash"] != user["password_hash"]:
                    raise AppError(401, "enrollment_failed", "Enrollment invitation is invalid, replaced or already used")
                self._check_switch(db, context["id"], current["login_name"])
                db.execute("UPDATE users SET key_jwk=?,key_fingerprint=?,updated_at=? WHERE id=?", (json.dumps(normalized), fingerprint, self.now(), current["id"]))
                db.execute("UPDATE invitations SET consumed_at=? WHERE token_hash=?", (self.now(), invitation["token_hash"]))
                self._audit(db, current["id"], "enrollment_complete", current["id"], "Supervised single-use browser invitation completed")
                return {"user": self.user_view(self._user(db, current["id"])), "enrolled": True, "next_step": "login"}
        except sqlite3.IntegrityError as exc:
            raise AppError(409, "credential_conflict", "This browser key is already registered to an active account") from exc

    def logout(self, actor):
        with self.store.transaction() as db:
            user = self._authorized(db, actor)
            now = self.now()
            db.execute("UPDATE sessions SET revoked_at=? WHERE token_hash=?", (now, actor.session_id))
            db.execute("DELETE FROM challenges WHERE browser_id=?", (actor.browser_id,))
            db.execute(
                "UPDATE capture_readiness SET ready_until=0,observed_frames=0,updated_at=? "
                "WHERE user_id=? AND browser_id=? AND round_id IN(SELECT id FROM capture_rounds WHERE state='prepared')",
                (now, user["id"], actor.browser_id),
            )
            if self.store.backend == "postgresql":
                v2_exists = db.execute("SELECT to_regclass('public.capture_v2_recordings')").fetchone()[0] is not None
            else:
                v2_exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='capture_v2_recordings'").fetchone() is not None
            if v2_exists:
                rows = db.execute(
                    "SELECT r.id,a.round_id FROM capture_v2_recordings r JOIN capture_attempts a ON a.id=r.id "
                    "JOIN capture_rounds rnd ON rnd.id=a.round_id "
                    "WHERE a.session_id=? AND a.user_id=? AND rnd.state='prepared' AND r.state='recording'",
                    (actor.session_id, user["id"]),
                ).fetchall()
                for row in rows:
                    db.execute("DELETE FROM capture_v2_chunks WHERE recording_id=?", (row["id"],))
                    db.execute("UPDATE capture_v2_recordings SET state='cancelled',reserved_bytes=0,updated_at=? WHERE id=?", (now, row["id"]))
                    db.execute("UPDATE capture_attempts SET status='manual_help',result_json=?,completed_at=? WHERE id=?", ('{"status":"error","reason":"student_logged_out"}', now, row["id"]))
                    if callable(getattr(self.capture_runtime, "_pop_recording_location", None)):
                        self.capture_runtime._pop_recording_location(row["round_id"], row["id"])
            self._audit(db, user["id"], "logout", user["id"], "Account logged out; enrollment and lesson locks retained")
        return {"logged_out": True}

    def create_user(self, actor, *, display_name, role, password, reason, email=None, login_name=None, hash_deadline=None):
        if email is not None and login_name is not None and email_address(email) != email_address(login_name):
            raise AppError(422, "invalid_email", "Use one email address for the account")
        name, label = email_address(email if email is not None else login_name), checked_text(display_name, "Display name", 100)
        checked_reason(reason)
        if role not in {"student", "lecturer", "admin"}:
            raise AppError(422, "invalid_role", "Choose student, lecturer or admin")
        with self.store.connection() as db:
            self._authorized(db, actor, {"admin"})
        password_hash = self.passwords.hash(password, deadline=hash_deadline)
        try:
            with self.store.transaction() as db:
                admin = self._authorized(db, actor, {"admin"})
                user_id = uuid.uuid4().hex
                db.execute("INSERT INTO users(id,login_name,display_name,role,password_hash,created_at,updated_at) VALUES(?,?,?,?,?,?,?)", (user_id, name, label, role, password_hash, self.now(), self.now()))
                invitation = self._invitation(db, user_id)
                self._audit(db, admin["id"], "create_user", user_id, reason)
                return {"user": self.user_view(self._user(db, user_id)), "invitation": invitation}
        except sqlite3.IntegrityError as exc:
            raise AppError(409, "account_conflict", "That email address already belongs to an account") from exc

    def set_email(self, actor, user_id, address, reason):
        address = email_address(address)
        checked_reason(reason)
        try:
            with self.store.transaction() as db:
                admin = self._authorized(db, actor, {"admin"})
                user = self._user(db, user_id)
                if user["login_name"] != address:
                    self._revoke(db, user_id)
                    db.execute("UPDATE users SET login_name=?,generation=generation+1,updated_at=? WHERE id=?", (address, self.now(), user_id))
                    self._audit(db, admin["id"], "account_email_changed", user_id, reason)
                current = self._user(db, user_id)
                invitation = self._invitation(db, user_id) if current["active"] and not current["key_fingerprint"] else None
                return {"user": self.user_view(current), "invitation": invitation,
                        "sign_in_required": user_id == admin["id"] and user["login_name"] != address}
        except sqlite3.IntegrityError as exc:
            raise AppError(409, "account_conflict", "That email address already belongs to an account") from exc

    def change_own_password(self, actor, current_password, new_password, *, hash_deadline=None):
        with self.store.connection() as db:
            user = dict(self._authorized(db, actor))
        failure_key = "password-change:" + actor.user["id"]
        self.rates.check(failure_key, 5, self.now(), record=False)
        if not self.passwords.verify(user["password_hash"], current_password, deadline=hash_deadline):
            self.rates.failed(failure_key, self.now())
            raise AppError(401, "invalid_current_password", "The current password was not accepted")
        password_hash = self.passwords.hash(new_password, deadline=hash_deadline)
        with self.store.transaction() as db:
            current = self._authorized(db, actor)
            if current["password_hash"] != user["password_hash"]:
                raise AppError(409, "account_context_changed", "The account changed; sign in again")
            self._revoke(db, current["id"])
            db.execute("UPDATE users SET password_hash=?,generation=generation+1,updated_at=? WHERE id=?", (password_hash, self.now(), current["id"]))
            self._audit(db, current["id"], "password_changed", current["id"], "Current password confirmed; registered browser retained")
        return {"password_changed": True, "sign_in_required": True}

    def change_own_email(self, actor, address, current_password, *, hash_deadline=None):
        address = email_address(address)
        with self.store.connection() as db:
            user = dict(self._authorized(db, actor))
        failure_key = "email-change:" + user["id"]
        self.rates.check(failure_key, 5, self.now(), record=False)
        if not self.passwords.verify(user["password_hash"], current_password, deadline=hash_deadline):
            self.rates.failed(failure_key, self.now())
            raise AppError(401, "invalid_current_password", "The current password was not accepted")
        try:
            with self.store.transaction() as db:
                current = self._authorized(db, actor)
                if any(current[key] != user[key] for key in ("password_hash", "login_name", "generation")):
                    raise AppError(409, "account_context_changed", "The account changed; sign in again")
                changed = current["login_name"] != address
                if changed:
                    self._revoke(db, current["id"])
                    db.execute("UPDATE users SET login_name=?,generation=generation+1,updated_at=? WHERE id=?", (address, self.now(), current["id"]))
                    self._audit(db, current["id"], "own_email_changed", current["id"], "Current password confirmed; registered browser retained")
                return {"user": self.user_view(self._user(db, current["id"])), "email_changed": changed,
                        "sign_in_required": changed, "registered_browser_retained": True}
        except sqlite3.IntegrityError as exc:
            raise AppError(409, "account_conflict", "That email address already belongs to an account") from exc

    def list_users(self, actor):
        with self.store.connection() as db:
            self._authorized(db, actor, {"admin"})
            return {"users": [self.user_view(x) for x in db.execute("SELECT * FROM users ORDER BY login_name LIMIT 5000")]}

    def invite_user(self, actor, user_id, reason):
        with self.store.transaction() as db:
            admin = self._authorized(db, actor, {"admin"})
            checked_reason(reason)
            invitation = self._invitation(db, user_id)
            self._audit(db, admin["id"], "issue_invitation", user_id, reason)
            return {"invitation": invitation}

    def _revoke(self, db, user_id):
        db.execute("UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL", (self.now(), user_id))
        db.execute("DELETE FROM challenges WHERE user_id=?", (user_id,))
        db.execute("DELETE FROM invitations WHERE user_id=?", (user_id,))
        db.execute("UPDATE password_reset_tokens SET consumed_at=? WHERE user_id=? AND consumed_at IS NULL", (self.now(), user_id))

    def _reset_device(self, db, user_id, actor_id, reason):
        user = self._user(db, user_id)
        checked_reason(reason)
        self._revoke(db, user_id)
        db.execute("UPDATE users SET key_jwk=NULL,key_fingerprint=NULL,generation=generation+1,updated_at=? WHERE id=?", (self.now(), user_id))
        invitation = self._invitation(db, user_id) if user["active"] else None
        self._audit(db, actor_id, "device_reset", user_id, reason)
        return {"user": self.user_view(self._user(db, user_id)), "invitation": invitation}

    def reset_device(self, actor, user_id, reason):
        with self.store.transaction() as db:
            admin = self._authorized(db, actor, {"admin"})
            return self._reset_device(db, user_id, admin["id"], reason)

    def reset_device_local(self, name, reason):
        name = normalize_login_name(name)
        with self.store.transaction() as db:
            user = db.execute("SELECT * FROM users WHERE login_name=?", (name,)).fetchone()
            if not user:
                raise AppError(404, "not_found", "Account was not found")
            return self._reset_device(db, user["id"], None, "Trusted local recovery: " + checked_reason(reason, 200))

    def reset_password(self, actor, user_id, password, reason, *, hash_deadline=None):
        checked_reason(reason)
        with self.store.connection() as db:
            self._authorized(db, actor, {"admin"})
            self._user(db, user_id)
        password_hash = self.passwords.hash(password, deadline=hash_deadline)
        with self.store.transaction() as db:
            admin = self._authorized(db, actor, {"admin"})
            self._user(db, user_id)
            self._revoke(db, user_id)
            db.execute("UPDATE users SET password_hash=?,generation=generation+1,updated_at=? WHERE id=?", (password_hash, self.now(), user_id))
            user = self._user(db, user_id)
            invitation = self._invitation(db, user_id) if user["active"] and not user["key_fingerprint"] else None
            self._audit(db, admin["id"], "password_reset", user_id, reason)
            return {"user": self.user_view(user), "invitation": invitation}

    def set_active(self, actor, user_id, active, reason):
        checked_reason(reason)
        with self.store.transaction() as db:
            admin = self._authorized(db, actor, {"admin"})
            target = self._user(db, user_id)
            if not active and target["active"] and target["role"] == "admin" and db.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1").fetchone()[0] <= 1:
                raise AppError(409, "last_administrator", "Keep at least one active administrator")
            if bool(target["active"]) != active:
                self._revoke(db, user_id)
                try:
                    db.execute("UPDATE users SET active=?,generation=generation+1,updated_at=? WHERE id=?", (int(active), self.now(), user_id))
                except sqlite3.IntegrityError as exc:
                    raise AppError(409, "credential_conflict", "An active account already uses this credential; replace the inactive credential before reactivation") from exc
                self._audit(db, admin["id"], "activate_user" if active else "deactivate_user", user_id, reason)
            return {"user": self.user_view(self._user(db, user_id))}

    @staticmethod
    def _class_view(row):
        return {"id": row["id"], "name": row["name"], "lecturer_id": row["lecturer_id"], "lecturer_name": row["lecturer_name"]}

    def _class(self, db, class_id, user):
        row = db.execute("SELECT c.*,u.display_name AS lecturer_name FROM classes c JOIN users u ON u.id=c.lecturer_id WHERE c.id=?", (class_id,)).fetchone()
        if not row:
            raise AppError(404, "not_found", "Class was not found")
        if user["role"] != "admin" and (user["role"] != "lecturer" or row["lecturer_id"] != user["id"]):
            raise AppError(403, "forbidden", "This class is not assigned to your account")
        return row

    def list_classes(self, actor, *, admin=False):
        with self.store.connection() as db:
            user = self._authorized(db, actor, {"admin"} if admin else {"lecturer", "admin"})
            query = "SELECT c.*,u.display_name AS lecturer_name FROM classes c JOIN users u ON u.id=c.lecturer_id"
            params = ()
            if user["role"] != "admin":
                query += " WHERE c.lecturer_id=?"
                params = (user["id"],)
            return {"classes": [self._class_view(x) for x in db.execute(query + " ORDER BY c.name LIMIT 5000", params)]}

    def create_class(self, actor, name, lecturer_id, reason):
        label = checked_text(name, "Class name", 100)
        with self.store.transaction() as db:
            admin = self._authorized(db, actor, {"admin"})
            lecturer = self._user(db, lecturer_id)
            if lecturer["role"] != "lecturer" or not lecturer["active"]:
                raise AppError(422, "invalid_lecturer", "Assign an active lecturer account")
            class_id = uuid.uuid4().hex
            db.execute("INSERT INTO classes VALUES(?,?,?)", (class_id, label, lecturer_id))
            self._audit(db, admin["id"], "create_class", class_id, reason)
            return {"class": self._class_view(self._class(db, class_id, admin))}

    def assign_lecturer(self, actor, class_id, lecturer_id, reason):
        with self.store.transaction() as db:
            admin = self._authorized(db, actor, {"admin"})
            self._class(db, class_id, admin)
            lecturer = self._user(db, lecturer_id)
            if lecturer["role"] != "lecturer" or not lecturer["active"]:
                raise AppError(422, "invalid_lecturer", "Assign an active lecturer account")
            db.execute("UPDATE classes SET lecturer_id=? WHERE id=?", (lecturer_id, class_id))
            self._audit(db, admin["id"], "assign_lecturer", class_id, reason)
            return {"class": self._class_view(self._class(db, class_id, admin))}

    def delete_class(self, actor, class_id, reason):
        clean_reason = checked_reason(reason)
        with self.store.transaction() as db:
            admin = self._authorized(db, actor, {"admin"})
            class_row = self._class(db, class_id, admin)
            if db.execute("SELECT 1 FROM lessons WHERE class_id=? AND state='open'", (class_id,)).fetchone():
                raise AppError(409, "lesson_open", "Close the open session for this class before deleting it")
            if self.store.backend == "postgresql":
                v2_exists = db.execute("SELECT to_regclass('public.capture_v2_rounds')").fetchone()[0] is not None
            else:
                v2_exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='capture_v2_rounds'").fetchone() is not None
            if v2_exists:
                db.execute("DELETE FROM cloud_v2_jobs WHERE round_id IN (SELECT id FROM capture_rounds WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?))", (class_id,))
                db.execute("DELETE FROM capture_v2_chunks WHERE recording_id IN (SELECT id FROM capture_attempts WHERE round_id IN (SELECT id FROM capture_rounds WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?)))", (class_id,))
                db.execute("DELETE FROM capture_v2_recordings WHERE id IN (SELECT id FROM capture_attempts WHERE round_id IN (SELECT id FROM capture_rounds WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?)))", (class_id,))
                db.execute("DELETE FROM capture_v2_rounds WHERE round_id IN (SELECT id FROM capture_rounds WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?))", (class_id,))
            db.execute("DELETE FROM capture_result_proofs WHERE attempt_id IN (SELECT id FROM capture_attempts WHERE round_id IN (SELECT id FROM capture_rounds WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?)))", (class_id,))
            db.execute("DELETE FROM capture_attempts WHERE round_id IN (SELECT id FROM capture_rounds WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?))", (class_id,))
            db.execute("DELETE FROM capture_readiness WHERE round_id IN (SELECT id FROM capture_rounds WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?))", (class_id,))
            db.execute("DELETE FROM capture_rounds WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?)", (class_id,))
            db.execute("DELETE FROM attendance_review_requests WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?)", (class_id,))
            db.execute("DELETE FROM lesson_attendance_roster WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?)", (class_id,))
            db.execute("DELETE FROM lesson_attendance_snapshots WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?)", (class_id,))
            db.execute("DELETE FROM attendance_decisions WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?)", (class_id,))
            db.execute("DELETE FROM browser_locks WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?)", (class_id,))
            db.execute("DELETE FROM challenges WHERE lesson_id IN (SELECT id FROM lessons WHERE class_id=?)", (class_id,))
            db.execute("DELETE FROM lessons WHERE class_id=?", (class_id,))
            db.execute("DELETE FROM enrolments WHERE class_id=?", (class_id,))
            db.execute("DELETE FROM classes WHERE id=?", (class_id,))
            self._audit(db, admin["id"], "delete_class", class_id, clean_reason)
            return {"deleted": True, "class": self._class_view(class_row)}

    def roster(self, actor, class_id, *, admin=False):
        with self.store.connection() as db:
            user = self._authorized(db, actor, {"admin"} if admin else {"lecturer", "admin"})
            class_row = self._class(db, class_id, user)
            students = db.execute("SELECT u.* FROM users u JOIN enrolments e ON u.id=e.student_id WHERE e.class_id=? ORDER BY u.login_name LIMIT 5000", (class_id,))
            return {"class": self._class_view(class_row), "students": [self.user_view(x) for x in students]}

    def set_enrolment(self, actor, class_id, student_id, reason, *, enrolled=True):
        with self.store.transaction() as db:
            admin = self._authorized(db, actor, {"admin"})
            self._class(db, class_id, admin)
            student = self._user(db, student_id)
            if student["role"] != "student" or (enrolled and not student["active"]):
                raise AppError(422, "invalid_student", "Enroll an active student account")
            if enrolled:
                db.execute("INSERT OR IGNORE INTO enrolments VALUES(?,?)", (class_id, student_id))
            else:
                db.execute("DELETE FROM enrolments WHERE class_id=? AND student_id=?", (class_id, student_id))
            self._audit(db, admin["id"], "enrol_student" if enrolled else "remove_enrolment", student_id, reason)
            return {"enrolled": enrolled}

    def set_enrolment_bulk(self, actor, class_id, student_ids, reason):
        clean_reason = checked_reason(reason)
        if not isinstance(student_ids, list) or not (1 <= len(student_ids) <= 500):
            raise AppError(422, "invalid_input", "Select at least one student to enroll")
        unique_ids = []
        seen = set()
        for sid in student_ids:
            if not isinstance(sid, str) or not (1 <= len(sid) <= 64):
                raise AppError(422, "invalid_student", "Enroll an active student account")
            if sid not in seen:
                seen.add(sid)
                unique_ids.append(sid)
        with self.store.transaction() as db:
            admin = self._authorized(db, actor, {"admin"})
            self._class(db, class_id, admin)
            for sid in unique_ids:
                student = self._user(db, sid)
                if student["role"] != "student" or not student["active"]:
                    raise AppError(422, "invalid_student", "Enroll an active student account")
            for sid in unique_ids:
                db.execute("INSERT OR IGNORE INTO enrolments VALUES(?,?)", (class_id, sid))
            self._audit(db, admin["id"], "enrol_student", class_id, clean_reason)
            return {"enrolled": True, "enrolled_count": len(unique_ids)}

    def _lesson_view(self, row, features=None, db=None):
        feats = features if features is not None else self.features(db=db)
        return {"id": row["id"], "class_id": row["class_id"], "class_name": row["class_name"],
                "title": row["title"], "state": row["state"], "created_at": row["created_at"],
                "closed_at": row["closed_at"], "created_by": row["created_by"], **feats}

    def _lesson(self, db, lesson_id):
        row = db.execute("SELECT l.*,c.name AS class_name,c.lecturer_id FROM lessons l JOIN classes c ON c.id=l.class_id WHERE l.id=?", (lesson_id,)).fetchone()
        if not row:
            raise AppError(404, "not_found", "Lesson was not found")
        return row

    def create_lesson(self, actor, class_id=None, title=None, *, class_name=None):
        if not class_id and not (class_name is not None and str(class_name).strip()):
            raise AppError(422, "invalid_input", "Choose one of your assigned classes")
        clean_name = checked_text(class_name, "Class name", 100) if (class_name is not None and str(class_name).strip()) else None
        clean_title = checked_text(title, "Lesson title", 100) if (title is not None and str(title).strip()) else None
        try:
            with self.store.transaction() as db:
                user = self._authorized(db, actor, {"lecturer", "admin"})
                if class_id:
                    class_row = self._class(db, class_id, user)
                    if clean_name and clean_name.casefold() != class_row["name"].strip().casefold():
                        raise AppError(422, "invalid_input", "Choose one of your assigned classes")
                else:
                    rows = db.execute("SELECT c.*,u.display_name AS lecturer_name FROM classes c JOIN users u ON u.id=c.lecturer_id WHERE LOWER(c.name)=LOWER(?) ORDER BY c.id", (clean_name,)).fetchall()
                    owned = [r for r in rows if user["role"] == "admin" or r["lecturer_id"] == user["id"]]
                    if not rows or not owned:
                        raise AppError(404 if not rows else 403, "not_found" if not rows else "forbidden", "Choose one of your assigned classes")
                    if len(owned) > 1:
                        raise AppError(409, "ambiguous_class", "Multiple assigned classes share that name; select the exact class")
                    class_row = owned[0]
                    class_id = class_row["id"]
                label = clean_title if clean_title is not None else class_row["name"]
                lesson_id = uuid.uuid4().hex
                db.execute("INSERT INTO lessons VALUES(?,?,?,'open',?,NULL,?)", (lesson_id, class_id, label, self.now(), user["id"]))
                audit_msg = "V2 acoustic lesson opened" if self.config.capture_v2_enabled else ("M2 acoustic lesson opened" if self.config.capture_enabled else "M1 roster lesson opened; audio disabled")
                self._audit(db, user["id"], "open_lesson", lesson_id, audit_msg)
                return {"lesson": self._lesson_view(self._lesson(db, lesson_id), db=db)}
        except sqlite3.IntegrityError as exc:
            raise AppError(409, "lesson_already_open", "Close the existing lesson for this class first") from exc

    def list_lessons(self, actor, *, student=False, include_closed=False):
        with self.store.connection() as db:
            user = self._authorized(db, actor, {"student"} if student else {"lecturer", "admin"})
            query = "SELECT l.*,c.name AS class_name"
            if not student:
                query += (",(SELECT COUNT(*) FROM attendance_review_requests q WHERE q.lesson_id=l.id "
                          "AND q.resolved_at IS NULL) AS pending_review_count")
            query += " FROM lessons l JOIN classes c ON c.id=l.class_id"
            params = ()
            if student:
                query += " JOIN enrolments e ON e.class_id=c.id WHERE e.student_id=?"
                if not include_closed:
                    query += " AND l.state='open'"
                params = (user["id"],)
            elif user["role"] == "lecturer":
                query += " WHERE c.lecturer_id=?"
                params = (user["id"],)
            feats = self.features(db=db)
            lessons = []
            for row in db.execute(query + " ORDER BY l.created_at DESC,l.id DESC LIMIT 5000", params):
                view = self._lesson_view(row, features=feats)
                if not student:
                    view["pending_review_count"] = row["pending_review_count"]
                lessons.append(view)
            return {"lessons": lessons}

    def close_lesson(self, actor, lesson_id, reason):
        clean_reason = checked_reason(reason)
        with self.store.transaction() as db:
            user = self._authorized(db, actor, {"lecturer", "admin"})
            lesson = self._lesson(db, lesson_id)
            self._class(db, lesson["class_id"], user)
            if lesson["state"] == "open":
                db.execute("INSERT INTO lesson_attendance_snapshots(lesson_id) VALUES(?)", (lesson_id,))
                db.execute(
                    "INSERT INTO lesson_attendance_roster(lesson_id,student_id) "
                    f"SELECT ?,student_id FROM ({_ATTENDANCE_MEMBERS}) members",
                    (lesson_id, lesson["class_id"], lesson_id, lesson_id),
                )
                db.execute("UPDATE lessons SET state='closed',closed_at=? WHERE id=?", (self.now(), lesson_id))
                if callable(getattr(self.capture_runtime, "close_round_in_tx", None)):
                    for row in db.execute(
                        "SELECT r.id FROM capture_rounds r JOIN capture_v2_rounds v ON v.round_id=r.id WHERE r.lesson_id=? AND r.state!='closed'",
                        (lesson_id,)
                    ).fetchall():
                        self.capture_runtime.close_round_in_tx(db, row["id"])
                db.execute("UPDATE capture_rounds SET state='closed' WHERE lesson_id=? AND state!='closed'", (lesson_id,))
                self._audit(db, user["id"], "close_lesson", lesson_id, clean_reason)
            return {"lesson": self._lesson_view(self._lesson(db, lesson_id), db=db)}

    def _enter(self, db, user, browser_id, lesson_id):
        if user["role"] != "student":
            raise AppError(403, "forbidden", "Only an enrolled student can enter a lesson")
        lesson = self._lesson(db, lesson_id)
        if lesson["state"] != "open":
            raise AppError(409, "lesson_closed", "This lesson is closed")
        if not db.execute("SELECT 1 FROM enrolments WHERE class_id=? AND student_id=?", (lesson["class_id"], user["id"])).fetchone():
            raise AppError(403, "not_enrolled", "This account is not enrolled in this class")
        lock = db.execute("SELECT user_id FROM browser_locks WHERE browser_id=? AND lesson_id=?", (browser_id, lesson_id)).fetchone()
        if lock and lock["user_id"] != user["id"]:
            raise AppError(409, "browser_lesson_locked", "This browser already entered the lesson using another account; contact the lecturer")
        if not lock:
            db.execute("INSERT INTO browser_locks VALUES(?,?,?,?)", (browser_id, lesson_id, user["id"], self.now()))
            self._audit(db, user["id"], "enter_lesson", lesson_id, "First successful enrolled account for this browser and lesson")
        return lesson

    def enter_lesson(self, actor, lesson_id):
        with self.store.transaction() as db:
            user = self._authorized(db, actor, {"student"})
            lesson = self._enter(db, user, actor.browser_id, lesson_id)
            return {"lesson": self._lesson_view(lesson, db=db), "entered": True}

    def audit(self, actor, limit=100, *, deleted=False):
        if type(limit) is not int or not 1 <= limit <= 200:
            raise AppError(422, "invalid_limit", "Choose an audit limit from 1 to 200")
        if type(deleted) is not bool:
            raise AppError(422, "invalid_input", "Choose an activity view")
        with self.store.connection() as db:
            self._authorized(db, actor, {"admin"})
            predicate = "d.event_id IS NOT NULL" if deleted else "d.event_id IS NULL"
            rows = db.execute("SELECT a.*,d.deleted_at,d.deleted_by FROM audit a LEFT JOIN audit_deletions d ON d.event_id=a.id WHERE " + predicate + " ORDER BY a.id DESC LIMIT ?", (limit,))
            return {"events": [dict(x) for x in rows], "deleted": deleted}

    def set_audit_deleted(self, actor, event_ids, *, deleted):
        if (type(deleted) is not bool or not isinstance(event_ids, list) or not 1 <= len(event_ids) <= 200
                or any(type(value) is not int or not 1 <= value <= 9223372036854775807 for value in event_ids)
                or len(set(event_ids)) != len(event_ids)):
            raise AppError(422, "invalid_input", "Select from 1 to 200 different activity entries")
        identifiers = sorted(event_ids)
        marks = ",".join("?" for _ in identifiers)
        with self.store.transaction() as db:
            admin = self._authorized(db, actor, {"admin"})
            rows = db.execute("SELECT a.id,d.event_id AS deleted_id FROM audit a LEFT JOIN audit_deletions d ON d.event_id=a.id WHERE a.id IN (" + marks + ")", identifiers).fetchall()
            if len(rows) != len(identifiers):
                raise AppError(404, "not_found", "One or more activity entries were not found; refresh the list")
            changed = sorted(row["id"] for row in rows if bool(row["deleted_id"] is not None) != deleted)
            now = self.now()
            for event_id in changed:
                if deleted:
                    db.execute("INSERT INTO audit_deletions(event_id,deleted_by,deleted_at) VALUES(?,?,?)", (event_id, admin["id"], now))
                else:
                    db.execute("DELETE FROM audit_deletions WHERE event_id=?", (event_id,))
            if changed:
                verb = "deleted" if deleted else "restored"
                self._audit(db, admin["id"], "activity_" + verb, None,
                            f"Administrator {verb} {len(changed)} activity entries; original records retained")
            key = "deleted" if deleted else "restored"
            return {key + "_ids": changed, key + "_count": len(changed)}

    def delete_all_audit(self, actor, through_id):
        if type(through_id) is not int or not 1 <= through_id <= 9223372036854775807:
            raise AppError(422, "invalid_input", "Refresh Activity before deleting all entries")
        with self.store.transaction() as db:
            admin = self._authorized(db, actor, {"admin"})
            deleted = db.execute(
                """INSERT INTO audit_deletions(event_id,deleted_by,deleted_at)
                   SELECT a.id,?,? FROM audit a
                   WHERE a.id<=? AND NOT EXISTS (
                       SELECT 1 FROM audit_deletions d WHERE d.event_id=a.id
                   )""",
                (admin["id"], self.now(), through_id),
            ).rowcount
            if deleted:
                self._audit(db, admin["id"], "activity_deleted", None,
                            f"Administrator deleted {deleted} activity entries; original records retained")
            return {"deleted_count": deleted}

    # M2 capture policy. No model is imported or constructed by this service.
    def _runtime_unavailable(self, reason=None):
        if self.config.capture_enabled:
            code = _runtime_diagnostic_code(reason)
            with self._runtime_diagnostic_lock:
                if self._last_runtime_diagnostic != code:
                    _RUNTIME_LOG.warning("Acoustic model unavailable: %s", code)
                    self._last_runtime_diagnostic = code
        return {"available": False, "state": "runtime_unavailable"}

    def runtime_availability(self, db=None):
        if self.capture_runtime is None:
            return self._runtime_unavailable()
        try:
            try:
                value = self.capture_runtime.availability(db=db)
            except TypeError:
                value = self.capture_runtime.availability()
            if not isinstance(value, dict) or value.get("available") is not True:
                return self._runtime_unavailable(value.get("reason") if isinstance(value, dict) else "invalid_response")
            with self._runtime_diagnostic_lock:
                self._last_runtime_diagnostic = None
            result = {"available": True, "state": "ready"}
            for name in ("model_bundle_sha256", "operating_rule_sha256"):
                if isinstance(value.get(name), str) and re.fullmatch(r"[a-f0-9]{64}", value[name]):
                    result[name] = value[name]
            return result
        except Exception as exc:
            return self._runtime_unavailable(type(exc).__name__ + ":")

    def _capture_active(self):
        # Explicit V2 selection replaces V1, including its fail-closed disabled
        # state while storage/model configuration is incomplete.
        if self.config.capture_v2_enabled:
            return bool(getattr(self.capture_runtime,"configured",False))
        return self.config.capture_enabled

    def features(self, db=None):
        active=self._capture_active()
        return {"audio_capture_enabled": active,
                "automatic_verification_enabled": active and self.runtime_availability(db=db)["available"]}

    def _capture_enabled(self):
        if not self._capture_active():
            raise AppError(409, "capture_disabled", "Capture is disabled on this server")

    def capture_info(self, actor):
        with self.store.connection() as db:
            self._authorized(db, actor)
            runtime = self.runtime_availability(db=db)
        return {"mode": "m2_capture", "capture_enabled": self._capture_active(),
                "playback_mode": self.config.playback_mode, "runtime": runtime, "min_score_raw": self.config.min_score_raw,
                "limits": {"max_seconds": 12, "max_bytes": CAPTURE_MAX_BYTES, "sample_rates": list(CAPTURE_RATES),
                           "ready_fresh_seconds": 15, "armed_seconds": 60, "upload_seconds": 45},
                "signal": SIGNAL, "server_time": self.now()}

    def _capture_cleanup(self, db):
        now = self.now()
        if callable(getattr(self.capture_runtime, "close_round_in_tx", None)):
            if self.store.backend == "postgresql":
                v2_exists = db.execute("SELECT to_regclass('public.capture_v2_rounds')").fetchone()[0] is not None
            else:
                v2_exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='capture_v2_rounds'").fetchone() is not None
            if v2_exists:
                for row in db.execute(
                    "SELECT r.id FROM capture_rounds r JOIN capture_v2_rounds v ON v.round_id=r.id "
                    "WHERE r.state='prepared' AND r.expires_at<=?", (now,),
                ).fetchall():
                    self.capture_runtime.close_round_in_tx(db, row["id"])
        db.execute("UPDATE capture_rounds SET state='closed' WHERE state='prepared' AND expires_at<=?", (now,))
        db.execute("DELETE FROM capture_result_proofs WHERE expires_at<=? OR consumed_at IS NOT NULL", (now,))
        db.execute("UPDATE capture_attempts SET status='incomplete',completed_at=?,result_json=? WHERE status='reserved' AND round_id IN(SELECT id FROM capture_rounds WHERE state='closed' OR upload_deadline<?)",
                   (now, '{"reason":"capture_not_received"}', now))
        db.execute("UPDATE capture_attempts SET status='manual_help',completed_at=?,lease_token=NULL,lease_until=NULL,result_json=? WHERE status IN('queued','processing') AND received_at<?",
                   (now, '{"reason":"processing_timeout"}', now - 86400))
        db.execute("UPDATE capture_attempts SET wav_bytes=NULL WHERE completed_at IS NOT NULL AND completed_at<?", (now - 3600,))

    def _needs_capture_cleanup(self, db, now=None):
        now = self.now() if now is None else now
        return db.execute(
            "SELECT 1 WHERE "
            "EXISTS(SELECT 1 FROM capture_rounds WHERE state='prepared' AND expires_at<=?) "
            "OR EXISTS(SELECT 1 FROM capture_result_proofs WHERE expires_at<=? OR consumed_at IS NOT NULL) "
            "OR EXISTS(SELECT 1 FROM capture_attempts WHERE status='reserved' AND round_id IN(SELECT id FROM capture_rounds WHERE state='closed' OR upload_deadline<?)) "
            "OR EXISTS(SELECT 1 FROM capture_attempts WHERE status IN('queued','processing') AND received_at<?) "
            "OR EXISTS(SELECT 1 FROM capture_attempts WHERE completed_at IS NOT NULL AND completed_at<? AND wav_bytes IS NOT NULL)",
            (now, now, now, now - 86400, now - 3600),
        ).fetchone() is not None

    def _cleanup_if_needed(self):
        now = self.now()
        with self._cleanup_lock:
            if 0.0 <= now - self._last_cleanup_check < 0.5:
                return
            self._last_cleanup_check = now
        with self.store.connection() as db:
            if not self._needs_capture_cleanup(db, now=now):
                return
        with self.store.transaction() as db:
            self._capture_cleanup(db)

    @staticmethod
    def _round_view(row):
        return {name: row[name] for name in ("id", "lesson_id", "state", "created_at", "expires_at", "started_at",
                                             "upload_deadline", "playback_claimed_at", "playback_mode")} | {"signal": SIGNAL}

    def _round(self, db, round_id):
        row = db.execute("SELECT * FROM capture_rounds WHERE id=?", (round_id,)).fetchone()
        if row is None:
            raise AppError(404, "not_found", "Capture round was not found")
        return row

    def _teacher_round(self, db, actor, round_id):
        user = self._authorized(db, actor, {"admin", "lecturer"})
        row = self._round(db, round_id)
        lesson = self._lesson(db, row["lesson_id"])
        self._class(db, lesson["class_id"], user)
        return user, row, lesson

    def _student_round(self, db, actor, round_id, *, enter=False):
        user = self._authorized(db, actor, {"student"})
        row = self._round(db, round_id)
        lesson = self._lesson(db, row["lesson_id"])
        if enter:
            self._enter(db, user, actor.browser_id, lesson["id"])
        else:
            if not db.execute("SELECT 1 FROM enrolments WHERE class_id=? AND student_id=?", (lesson["class_id"], user["id"])).fetchone():
                raise AppError(403, "not_enrolled", "This account is not enrolled in this class")
            lock = db.execute("SELECT user_id FROM browser_locks WHERE browser_id=? AND lesson_id=?", (actor.browser_id, lesson["id"])).fetchone()
            if lock and lock["user_id"] != user["id"]:
                raise AppError(409, "browser_lesson_locked", "This browser entered the lesson with another account")
        return user, row, lesson

    @staticmethod
    def _open_round(row, lesson):
        if row["state"] == "closed" or lesson["state"] != "open":
            raise AppError(409, "round_closed", "This capture round is closed; contact the lecturer")

    def prepare_round(self, actor, lesson_id):
        self._capture_enabled()
        with self.store.transaction() as db:
            self._capture_cleanup(db)
            user = self._authorized(db, actor, {"admin", "lecturer"})
            lesson = self._lesson(db, lesson_id)
            self._class(db, lesson["class_id"], user)
            if lesson["state"] != "open":
                raise AppError(409, "lesson_closed", "This lesson is closed")
            if db.execute("SELECT 1 FROM capture_rounds WHERE lesson_id=? AND state!='closed'", (lesson_id,)).fetchone():
                raise AppError(409, "round_already_open", "Close the current capture round before preparing another")
            if db.execute("SELECT COUNT(*) FROM capture_rounds").fetchone()[0] >= 1000:
                raise AppError(503, "capture_capacity", "Capture history capacity reached; contact the administrator")
            code = None
            for _ in range(32):
                candidate = f"{secrets.randbelow(10000):04d}"
                if not db.execute("SELECT 1 FROM capture_rounds WHERE lesson_id=? AND private_code=?", (lesson_id, candidate)).fetchone():
                    code = candidate
                    break
            if code is None:
                raise AppError(503, "capture_capacity", "A fresh round could not be prepared; retry or contact the administrator")
            round_id, now = uuid.uuid4().hex, self.now()
            db.execute("INSERT INTO capture_rounds(id,lesson_id,private_code,state,created_at,expires_at,playback_mode,created_by) VALUES(?,?,?,'prepared',?,?,?,?)",
                       (round_id, lesson_id, code, now, now + 120, self.config.playback_mode, user["id"]))
            self._audit(db, user["id"], "prepare_capture_round", round_id, "Fresh capture round prepared; no playback yet")
            return {"round": self._round_view(self._round(db, round_id)), "private_code": code, "server_time": now}

    def _ready_view(self, row, actor=None):
        if row is None:
            return {"ready": False, "ready_until": None, "eligible": False}
        matches = actor is None or (row["browser_id"] == actor.browser_id and row["generation"] == actor.user["generation"])
        return {"ready": matches and row["ready_until"] > self.now(), "ready_until": row["ready_until"],
                "eligible": matches and bool(row["eligible"])}

    def readiness(self, actor, round_id):
        self._capture_enabled()
        self._cleanup_if_needed()
        with self.store.connection() as db:
            _, row, lesson = self._teacher_round(db, actor, round_id)
            roster = db.execute("SELECT u.* FROM users u JOIN enrolments e ON e.student_id=u.id WHERE e.class_id=? ORDER BY u.login_name LIMIT 500", (lesson["class_id"],)).fetchall()
            readiness_map = {r["user_id"]: r for r in db.execute("SELECT * FROM capture_readiness WHERE round_id=?", (round_id,))}
            attempts_map = {r["user_id"]: r for r in db.execute("SELECT * FROM capture_attempts WHERE round_id=?", (round_id,))}
            students = []
            for user in roster:
                uid = user["id"]
                ready = readiness_map.get(uid)
                view = self._ready_view(ready)
                if not user["active"] or (ready and ready["generation"] != user["generation"]):
                    view.update(ready=False, eligible=False)
                attempt = attempts_map.get(uid)
                students.append({"id": uid, "login_name": user["login_name"], "display_name": user["display_name"],
                                 **view, "capture": self._capture_view(attempt, lesson["id"]) if attempt else None})
            return {"round": self._round_view(row), "students": students,
                    "ready_count": sum(x["ready"] for x in students), "server_time": self.now()}

    def _session_context(self, db, lesson, features=None):
        following = []
        if lesson["state"] == "closed":
            following = db.execute("SELECT l.*,c.name class_name FROM lessons l JOIN classes c ON c.id=l.class_id WHERE l.class_id=? AND l.state='open' AND l.id<>? ORDER BY l.created_at DESC,l.id DESC LIMIT 2", (lesson["class_id"], lesson["id"])).fetchall()
        feats = features if features is not None else self.features(db=db)
        return {"lesson": self._lesson_view(lesson, features=feats),
                "next_lesson": self._lesson_view(following[0], features=feats) if len(following) == 1 else None}

    def teacher_current_round(self, actor, lesson_id):
        self._capture_enabled()
        self._cleanup_if_needed()
        with self.store.connection() as db:
            user = self._authorized(db, actor, {"admin", "lecturer"})
            lesson = self._lesson(db, lesson_id)
            self._class(db, lesson["class_id"], user)
            row = db.execute("SELECT * FROM capture_rounds WHERE lesson_id=? ORDER BY created_at DESC,id DESC LIMIT 1", (lesson_id,)).fetchone()
            return {**self._session_context(db, lesson), "round": self._round_view(row) if row else None, "server_time": self.now()}

    def current_round(self, actor, lesson_id):
        self._capture_enabled()
        self._cleanup_if_needed()
        with self.store.connection() as db:
            user = self._authorized(db, actor, {"student"})
            lesson = self._lesson(db, lesson_id)
            if not db.execute("SELECT 1 FROM enrolments WHERE class_id=? AND student_id=?", (lesson["class_id"], user["id"])).fetchone():
                raise AppError(403, "not_enrolled", "This account is not enrolled in this class")
            row = db.execute("SELECT * FROM capture_rounds WHERE lesson_id=? ORDER BY created_at DESC,id DESC LIMIT 1", (lesson_id,)).fetchone()
            ready = attempt = None
            if row:
                self._student_round(db, actor, row["id"])
                ready = db.execute("SELECT * FROM capture_readiness WHERE round_id=? AND user_id=?", (row["id"], user["id"])).fetchone()
                attempt = db.execute("SELECT * FROM capture_attempts WHERE round_id=? AND user_id=?", (row["id"], user["id"])).fetchone()
            return {**self._session_context(db, lesson), "round": self._round_view(row) if row else None, "readiness": self._ready_view(ready, actor),
                    "capture": self._capture_view(attempt, lesson_id) if attempt else None, "server_time": self.now()}

    def set_ready(self, actor, round_id, *, active, sample_rate=None, observed_frames=None):
        self._capture_enabled()
        with self.store.transaction() as db:
            self._capture_cleanup(db)
            user, row, lesson = self._student_round(db, actor, round_id, enter=True)
            self._open_round(row, lesson)
            now = self.now()
            old = db.execute("SELECT * FROM capture_readiness WHERE round_id=? AND user_id=?", (round_id, user["id"])).fetchone()
            if not active:
                if old:
                    db.execute("UPDATE capture_readiness SET ready_until=0,observed_frames=0,updated_at=? WHERE round_id=? AND user_id=?", (now, round_id, user["id"]))
            else:
                if sample_rate not in CAPTURE_RATES or isinstance(observed_frames, bool) or not isinstance(observed_frames, int) or not 256 <= observed_frames <= sample_rate * 120:
                    raise AppError(422, "invalid_readiness", "Readiness requires supported-rate microphone samples")
                if row["state"] == "prepared" and actor.expires_at - now < 45:
                    raise AppError(409, "session_too_short", "Renew your sign-in before recording")
                if row["state"] == "started":
                    if not old or not old["eligible"] or old["browser_id"] != actor.browser_id or old["generation"] != user["generation"] or now > row["upload_deadline"]:
                        raise AppError(409, "not_ready", "Only students ready before playback may continue this capture")
                elif row["state"] != "prepared" or row["expires_at"] <= now:
                    raise AppError(409, "round_not_prepared", "Prepare a new capture round")
                increasing = old is None or old["ready_until"] <= now or observed_frames > old["observed_frames"]
                if old and old["ready_until"] > now and (old["browser_id"] != actor.browser_id or old["generation"] != user["generation"] or old["sample_rate"] != sample_rate):
                    raise AppError(409, "not_ready", "Cancel the previous listening session before arming again")
                if old is None:
                    if db.execute("SELECT COUNT(*) FROM capture_readiness WHERE round_id=?", (round_id,)).fetchone()[0] >= 200:
                        raise AppError(503, "capture_capacity", "Readiness capacity reached; contact the lecturer")
                    db.execute("INSERT INTO capture_readiness VALUES(?,?,?,?,?,?,?,0,?)", (round_id, user["id"], actor.browser_id, user["generation"], sample_rate, observed_frames, now + 15, now))
                elif increasing:
                    db.execute("UPDATE capture_readiness SET browser_id=?,generation=?,sample_rate=?,observed_frames=?,ready_until=?,updated_at=? WHERE round_id=? AND user_id=?",
                               (actor.browser_id, user["generation"], sample_rate, observed_frames, now + 15, now, round_id, user["id"]))
            ready = db.execute("SELECT * FROM capture_readiness WHERE round_id=? AND user_id=?", (round_id, user["id"])).fetchone()
            return {"round": self._round_view(row), "readiness": self._ready_view(ready, actor), "server_time": now}

    def start_round(self, actor, round_id):
        self._capture_enabled()
        with self.store.transaction() as db:
            self._capture_cleanup(db)
            user, row, lesson = self._teacher_round(db, actor, round_id)
            self._open_round(row, lesson)
            if row["state"] != "prepared":
                raise AppError(409, "round_already_started", "This round has already started; playback cannot be restarted")
            if row["playback_mode"] not in {"browser_development", "pi_alsa"} or row["playback_mode"] != self.config.playback_mode:
                raise AppError(503, "playback_unavailable", "No playback adapter is enabled; no speaker playback has been claimed")
            if row["playback_mode"] == "pi_alsa":
                if self.hub_player is None:
                    raise AppError(503, "playback_unavailable", "The Pi speaker adapter is unavailable; this round has not started")
                try:
                    hub_avail = self.hub_player.availability(db=db)
                except TypeError:
                    hub_avail = self.hub_player.availability()
                if not hub_avail.get("available"):
                    raise AppError(503, "playback_unavailable", "The Pi speaker adapter is unavailable; this round has not started")
            now = self.now()
            eligible = db.execute("SELECT r.user_id FROM capture_readiness r JOIN users u ON u.id=r.user_id JOIN enrolments e ON e.student_id=u.id WHERE r.round_id=? AND r.ready_until>? AND r.generation=u.generation AND u.active=1 AND u.role='student' AND e.class_id=?", (round_id, now, lesson["class_id"])).fetchall()
            if not eligible:
                raise AppError(409, "not_ready", "No enrolled microphone has fresh readiness")
            for item in eligible:
                db.execute("UPDATE capture_readiness SET eligible=1 WHERE round_id=? AND user_id=?", (round_id, item["user_id"]))
            db.execute("UPDATE capture_rounds SET state='started',started_at=?,upload_deadline=? WHERE id=?", (now, now + 45, round_id))
            self._audit(db, user["id"], "start_capture_round", round_id, "Readiness frozen; one broadcast authorized via " + row["playback_mode"])
            return {"round": self._round_view(self._round(db, round_id)), "eligible_count": len(eligible), "server_time": now}

    def playback(self, actor, round_id):
        return self._claim_playback(actor, round_id, "browser_development")

    def play_on_hub(self, actor, round_id):
        # The browser submits one command. Once this worker accepts it, leaving
        # the lecturer view cannot suppress the second half of dispatch.
        with self.store.connection() as db:
            _, pending, lesson = self._teacher_round(db, actor, round_id)
            self._open_round(pending, lesson)
            if pending["playback_mode"] != "pi_alsa" or self.config.playback_mode != "pi_alsa":
                raise AppError(503, "playback_unavailable", "No Pi playback adapter is enabled")
            needs_start = pending["state"] == "prepared"
        if needs_start:
            self.start_round(actor, round_id)
        audio = self._claim_playback(actor, round_id, "pi_alsa")
        if self.hub_player is None:
            raise AppError(503, "playback_unavailable", "The hub speaker adapter is unavailable; prepare a new round")
        # Rendering may load libraries or stall. Recheck admission immediately
        # before physical output, keeping the claim consumed on every failure.
        with self.store.connection() as db:
            _, row, lesson = self._teacher_round(db, actor, round_id)
            self._open_round(row, lesson)
            if row["state"] != "started" or row["upload_deadline"] - self.now() < 20:
                raise AppError(409, "playback_too_late", "Hub playback arrived too late; close this round and prepare another")
        result = self.hub_player.play(audio)
        return {"playback": result, "server_time": self.now()}

    def _claim_playback(self, actor, round_id, mode):
        self._capture_enabled()
        with self.store.transaction() as db:
            user, row, lesson = self._teacher_round(db, actor, round_id)
            self._open_round(row, lesson)
            if row["state"] != "started" or self.now() > row["upload_deadline"]:
                raise AppError(409, "round_not_started", "Start a fresh capture round before playback")
            if row["playback_mode"] != mode or self.config.playback_mode != mode:
                raise AppError(503, "playback_unavailable", "No playback adapter is enabled")
            if row["playback_claimed_at"] is not None:
                raise AppError(409, "playback_already_claimed", "This broadcast was already claimed; prepare a new round after a failed delivery")
            if row["upload_deadline"] - self.now() < 13.2:
                raise AppError(409, "playback_too_late", "Too little capture time remains; close this round and prepare another")
            code = row["private_code"]
            db.execute("UPDATE capture_rounds SET playback_claimed_at=? WHERE id=?", (self.now(), round_id))
            self._audit(db, user["id"], "claim_capture_playback", round_id, "Single " + mode + " delivery; physical playback is not attested")
        try:
            if self.playback_builder is not None:
                audio = self.playback_builder(code)
            else:
                from .audio_signal import encode_pcm16_wav, render_broadcast
                audio = encode_pcm16_wav(render_broadcast(code), 32000)
            self.wav_metadata(audio)
            return audio
        except Exception as exc:
            raise AppError(503, "playback_unavailable", "The one-use playback delivery failed; prepare a new round and seek lecturer help") from exc

    def public_cue(self, actor):
        self._capture_enabled()
        with self.store.connection() as db:
            self._authorized(db, actor)
        try:
            from .audio_signal import encode_pcm16_wav, generate_public_cue
            return encode_pcm16_wav(generate_public_cue(), 32000)
        except Exception as exc:
            raise AppError(503, "playback_unavailable", "The public cue renderer is unavailable") from exc

    def close_round(self, actor, round_id, reason):
        self._capture_enabled()
        with self.store.transaction() as db:
            user, row, _ = self._teacher_round(db, actor, round_id)
            checked_reason(reason)
            if row["state"] != "closed":
                db.execute("UPDATE capture_rounds SET state='closed' WHERE id=?", (round_id,))
                self._audit(db, user["id"], "close_capture_round", round_id, reason)
            self._capture_cleanup(db)
            return {"round": self._round_view(self._round(db, round_id)), "server_time": self.now()}

    @staticmethod
    def wav_metadata(audio):
        if not isinstance(audio, bytes) or len(audio) < 46 or len(audio) > CAPTURE_MAX_BYTES:
            raise AppError(422, "invalid_wav", "A bounded mono PCM16 WAV recording is required")
        try:
            riff, size, wave, fmt, fmt_size, format_id, channels, rate, byte_rate, align, bits, data_tag, data_size = struct.unpack("<4sI4s4sIHHIIHH4sI", audio[:44])
        except struct.error as exc:
            raise AppError(422, "invalid_wav", "The WAV header is invalid") from exc
        if (riff, wave, fmt, fmt_size, format_id, channels, align, bits, data_tag) != (b"RIFF", b"WAVE", b"fmt ", 16, 1, 1, 2, 16, b"data") or size != len(audio) - 8 or data_size != len(audio) - 44 or data_size % 2 or byte_rate != rate * 2:
            raise AppError(422, "invalid_wav", "Use the portal's canonical mono PCM16 WAV format")
        if rate not in CAPTURE_RATES:
            raise AppError(422, "unsupported_sample_rate", "The microphone sample rate is unsupported")
        count = data_size // 2
        if not 1 <= count <= rate * 12:
            raise AppError(422, "invalid_wav", "The recording duration exceeds the supported bound")
        return {"sample_rate": rate, "sample_count": count, "pcm_sha256": digest(audio[44:]), "wav_sha256": digest(audio)}

    def capture_challenge(self, actor, round_id, *, capture_id, pcm_sha256, sample_rate, sample_count):
        self._capture_enabled()
        if not re.fullmatch(r"[A-Fa-f0-9-]{16,64}", capture_id) or not re.fullmatch(r"[a-f0-9]{64}", pcm_sha256) or sample_rate not in CAPTURE_RATES or isinstance(sample_count, bool) or not isinstance(sample_count, int) or not 1 <= sample_count <= sample_rate * 12:
            raise AppError(422, "invalid_capture", "Check recording identity, digest and sample settings")
        with self.store.transaction() as db:
            self._capture_cleanup(db)
            user, row, lesson = self._student_round(db, actor, round_id, enter=True)
            self._open_round(row, lesson)
            now = self.now()
            if row["state"] != "started" or row["playback_claimed_at"] is None:
                raise AppError(409, "round_not_started", "The broadcast has not been claimed")
            if now >= row["upload_deadline"]:
                raise AppError(409, "capture_late", "The capture upload window ended; seek lecturer help")
            if actor.expires_at - now < 45:
                raise AppError(409, "session_too_short", "Renew your sign-in before starting this capture proof")
            ready = db.execute("SELECT * FROM capture_readiness WHERE round_id=? AND user_id=?", (round_id, user["id"])).fetchone()
            if not ready or not ready["eligible"] or ready["browser_id"] != actor.browser_id or ready["generation"] != user["generation"]:
                raise AppError(409, "not_ready", "This browser was not ready before the once-only broadcast")
            existing = db.execute("SELECT * FROM capture_attempts WHERE round_id=? AND user_id=?", (round_id, user["id"])).fetchone()
            if existing:
                if (existing["id"], existing["pcm_sha256"], existing["sample_rate"], existing["sample_count"], existing["session_id"], existing["browser_id"], existing["generation"]) != (capture_id, pcm_sha256, sample_rate, sample_count, actor.session_id, actor.browser_id, user["generation"]) or existing["status"] != "reserved":
                    raise AppError(409, "capture_conflict", "One immutable recording is allowed per account and round")
                return {"capture_id": capture_id, "challenge_id": existing["challenge_id"], "payload_b64": b64encode(existing["nonce_payload"]), "expires_at": existing["proof_expires_at"], "server_time": now}
            if db.execute("SELECT COUNT(*) FROM capture_attempts").fetchone()[0] >= 10000:
                raise AppError(503, "capture_capacity", "Capture history capacity reached; contact the administrator")
            challenge_id, expiry = uuid.uuid4().hex, min(now + 45, row["upload_deadline"], actor.expires_at)
            payload = canonical({"protocol": "attendance-capture-v1", "action": "capture", "nonce": token(), "origin": self.config.origin,
                                 "round_id": round_id, "lesson_id": lesson["id"], "capture_id": capture_id, "user_id": user["id"],
                                 "browser_id": actor.browser_id, "credential_generation": user["generation"], "session_id": actor.session_id,
                                 "public_key_fingerprint": user["key_fingerprint"],
                                 "pcm_sha256": pcm_sha256, "sample_rate": sample_rate, "sample_count": sample_count,
                                 "raw_score_cutoff": self.config.min_score_raw, "expires_at": expiry})
            try:
                db.execute("INSERT INTO capture_attempts(id,round_id,user_id,browser_id,generation,session_id,pcm_sha256,sample_rate,sample_count,challenge_id,nonce_payload,proof_expires_at,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'reserved',?)",
                           (capture_id, round_id, user["id"], actor.browser_id, user["generation"], actor.session_id, pcm_sha256, sample_rate, sample_count, challenge_id, payload, expiry, now))
            except sqlite3.IntegrityError as exc:
                raise AppError(409, "capture_conflict", "That recording identity is already in use") from exc
            return {"capture_id": capture_id, "challenge_id": challenge_id, "payload_b64": b64encode(payload), "expires_at": expiry, "server_time": now}

    @staticmethod
    def _capture_view(row, lesson_id=None):
        result = json.loads(row["result_json"]) if row["result_json"] else None
        return {"id": row["id"], "round_id": row["round_id"], "lesson_id": row["lesson_id"] if "lesson_id" in row.keys() else lesson_id,
                "status": row["status"], "received_at": row["received_at"], "completed_at": row["completed_at"],
                "automatic_verified": row["status"] == "verified", "result": result,
                "manual_decision": json.loads(row["manual_json"]) if row["manual_json"] else None}

    def _attempt(self, db, capture_id):
        row = db.execute("SELECT a.*,r.lesson_id FROM capture_attempts a JOIN capture_rounds r ON r.id=a.round_id WHERE a.id=?", (capture_id,)).fetchone()
        if row is None:
            raise AppError(404, "not_found", "Capture was not found")
        return row

    def _receipt(self, db, row, *, idempotent=False):
        return {"capture": self._capture_view(self._attempt(db, row["id"])), "receipt_token": row["receipt_token"],
                "receipt_expires_at": row["receipt_expires_at"], "idempotent": idempotent, "server_time": self.now()}

    def admit_capture(self, actor, round_id, capture_id, challenge_id, signature, audio, received_at=None):
        self._capture_enabled()
        received = self.now() if received_at is None else float(received_at)
        if not math.isfinite(received) or received > self.now() or self.now() - received > CAPTURE_ADMISSION_SECONDS:
            raise AppError(409, "capture_late", "Capture admission exceeded its bounded receipt window; seek lecturer review")
        settings = self.wav_metadata(audio)
        with self.store.transaction() as db:
            if self.now() - received > CAPTURE_ADMISSION_SECONDS:
                raise AppError(409, "capture_late", "Capture admission exceeded its bounded receipt window; seek lecturer review")
            # Arrival-time expiry preserves on-time work waiting for this transaction;
            # revocation/generation are still checked against current durable state.
            user = db.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.browser_id=? AND s.revoked_at IS NULL AND s.expires_at>? AND u.active=1 AND s.generation=u.generation AND u.role='student'",
                              (actor.session_id, actor.browser_id, received)).fetchone()
            if user is None:
                raise AppError(401, "authentication_required", "A valid student session is required at full upload receipt")
            try:
                row = self._attempt(db, capture_id)
            except AppError as exc:
                if exc.status == 404:
                    raise AppError(409, "capture_conflict", "The recording identity is not bound to this capture attempt") from exc
                raise
            if (row["round_id"], row["user_id"], row["browser_id"], row["generation"], row["session_id"], row["challenge_id"]) != (round_id, user["id"], actor.browser_id, user["generation"], actor.session_id, challenge_id):
                raise AppError(409, "capture_conflict", "This recording belongs to another account, session or round")
            identity = (settings["pcm_sha256"], settings["sample_rate"], settings["sample_count"])
            if identity != (row["pcm_sha256"], row["sample_rate"], row["sample_count"]):
                raise AppError(409, "capture_conflict", "The recording differs from its signed capture binding")
            if row["received_at"] is not None:
                if row["wav_hash"] != settings["wav_sha256"] or row["signature_hash"] != digest(signature):
                    raise AppError(409, "capture_conflict", "Only an identical recording/proof may be retried")
                return self._receipt(db, row, idempotent=True)
            round_row = self._round(db, round_id)
            lesson = self._lesson(db, round_row["lesson_id"])
            self._open_round(round_row, lesson)
            self._enter(db, user, actor.browser_id, lesson["id"])
            timed_out_reservation = (row["status"] == "incomplete" and row["received_at"] is None
                                     and row["result_json"] == '{"reason":"capture_not_received"}')
            if round_row["state"] != "started" or round_row["playback_claimed_at"] is None or (row["status"] != "reserved" and not timed_out_reservation):
                raise AppError(409, "capture_conflict", "This capture request is no longer admissible")
            if received > self.now() or received < round_row["started_at"] or received > round_row["upload_deadline"] or received >= row["proof_expires_at"]:
                raise AppError(409, "capture_late", "The complete recording was not received within its upload window")
            if not verify_proof(json.loads(user["key_jwk"]), row["nonce_payload"], signature):
                raise AppError(401, "invalid_capture_proof", "The enrolled browser's capture signature was not accepted")
            pending = db.execute("SELECT COUNT(*) FROM capture_attempts WHERE status IN('queued','processing')").fetchone()[0]
            stored = db.execute("SELECT COALESCE(SUM(length(wav_bytes)),0) FROM capture_attempts").fetchone()[0]
            if pending >= self.config.capture_queue_limit or stored + len(audio) > self.config.capture_storage_limit_bytes:
                raise AppError(503, "capture_capacity", "Capture storage or processing queue is full; contact the lecturer")
            receipt = token()
            db.execute("UPDATE capture_attempts SET status='queued',completed_at=NULL,result_json=NULL,wav_bytes=?,wav_hash=?,signature_hash=?,received_at=?,receipt_token=?,receipt_expires_at=? WHERE id=? AND status IN('reserved','incomplete')",
                       (audio, settings["wav_sha256"], digest(signature), received, receipt, received + 900, capture_id))
            self._audit(db, user["id"], "admit_capture", capture_id, "One signed recording durably received within the round window")
            return self._receipt(db, self._attempt(db, capture_id))

    def capture_result(self, actor, capture_id):
        self._capture_enabled()
        self._cleanup_if_needed()
        with self.store.connection() as db:
            user = self._authorized(db, actor)
            row = self._attempt(db, capture_id)
            if row["user_id"] != user["id"]:
                lesson = self._lesson(db, row["lesson_id"])
                self._class(db, lesson["class_id"], user)
            view = self._capture_view(row)
            if user["role"] == "student" and isinstance(view.get("result"), dict):
                view["result"] = {"status": view["result"].get("status"), "reason": self._safe_capture_reason(row)}
            return {"capture": view, "server_time": self.now()}

    def capture_help(self, actor, round_id, reason):
        self._capture_enabled()
        reason = checked_reason(reason)
        with self.store.transaction() as db:
            user, row, _ = self._student_round(db, actor, round_id)
            attempt = db.execute("SELECT * FROM capture_attempts WHERE round_id=? AND user_id=?", (round_id, user["id"])).fetchone()
            now = self.now()
            if attempt is None:
                if db.execute("SELECT COUNT(*) FROM capture_attempts").fetchone()[0] >= 10000:
                    raise AppError(503, "capture_capacity", "Capture history capacity reached; contact the administrator")
                capture_id = uuid.uuid4().hex
                db.execute("INSERT INTO capture_attempts(id,round_id,user_id,browser_id,generation,session_id,status,result_json,created_at,completed_at) VALUES(?,?,?,?,?,?,'manual_help',?,?,?)",
                           (capture_id, round_id, user["id"], actor.browser_id, user["generation"], actor.session_id, json.dumps({"reason": reason}), now, now))
                self._audit(db, user["id"], "capture_help", capture_id, reason)
            else:
                capture_id = attempt["id"]
                if attempt["status"] in {"reserved", "incomplete", "manual_help"}:
                    result = json.loads(attempt["result_json"]) if attempt["result_json"] else {}
                    result["help_reason"] = reason
                    db.execute("UPDATE capture_attempts SET status='manual_help',completed_at=COALESCE(completed_at,?),result_json=? WHERE id=?", (now, json.dumps(result), capture_id))
                self._audit(db, user["id"], "capture_help", capture_id, reason)
            db.execute("UPDATE capture_readiness SET ready_until=0 WHERE round_id=? AND user_id=?", (round_id, user["id"]))
            return {"capture": self._capture_view(self._attempt(db, capture_id)), "server_time": now}

    def manual_capture(self, actor, capture_id, present, reason):
        self._capture_enabled()
        reason = checked_reason(reason)
        with self.store.transaction() as db:
            user = self._authorized(db, actor, {"admin", "lecturer"})
            row = self._attempt(db, capture_id)
            lesson = self._lesson(db, row["lesson_id"])
            self._class(db, lesson["class_id"], user)
            decision = {"present": bool(present), "reason": reason, "actor_id": user["id"], "recorded_at": self.now(), "automatic": False}
            db.execute("UPDATE capture_attempts SET manual_json=? WHERE id=?", (json.dumps(decision), capture_id))
            self._save_attendance_decision(db, user, lesson["id"], row["user_id"], present, reason)
            self._audit(db, user["id"], "manual_capture_decision", capture_id, reason)
            return {"capture": self._capture_view(self._attempt(db, capture_id)), "server_time": self.now()}

    def _save_attendance_decision(self, db, user, lesson_id, student_id, present, reason):
        now = self.now()
        db.execute("INSERT INTO attendance_decisions VALUES(?,?,?,?,?,?) ON CONFLICT(lesson_id,student_id) DO UPDATE SET present=excluded.present,reason=excluded.reason,actor_id=excluded.actor_id,recorded_at=excluded.recorded_at",
                   (lesson_id, student_id, int(present), reason, user["id"], now))
        db.execute("UPDATE attendance_review_requests SET resolved_at=? WHERE lesson_id=? AND student_id=? AND resolved_at IS NULL",
                   (now, lesson_id, student_id))
        self._audit(db, user["id"], "mark_lesson_present" if present else "mark_lesson_absent",
                    lesson_id + ":" + student_id, reason)

    @staticmethod
    def _attendance_roster_frozen(db, lesson_id):
        return db.execute("SELECT 1 FROM lesson_attendance_snapshots WHERE lesson_id=?", (lesson_id,)).fetchone() is not None

    @staticmethod
    def _attendance_member(db, lesson, student_id, frozen):
        if frozen:
            return db.execute("SELECT 1 FROM lesson_attendance_roster WHERE lesson_id=? AND student_id=?",
                              (lesson["id"], student_id)).fetchone() is not None
        if db.execute("SELECT 1 FROM enrolments WHERE class_id=? AND student_id=?",
                      (lesson["class_id"], student_id)).fetchone():
            return True
        if lesson["state"] != "closed":
            return False
        return db.execute(
            "SELECT 1 FROM attendance_decisions WHERE lesson_id=? AND student_id=? "
            "UNION ALL SELECT 1 FROM capture_attempts a JOIN capture_rounds r ON r.id=a.round_id "
            f"WHERE r.lesson_id=? AND a.user_id=? AND {_ATTENDANCE_EVIDENCE} LIMIT 1",
            (lesson["id"], student_id, lesson["id"], student_id),
        ).fetchone() is not None

    def manual_lesson_attendance(self, actor, lesson_id, student_id, present, reason):
        reason = checked_reason(reason)
        with self.store.transaction() as db:
            user = self._authorized(db, actor, {"admin", "lecturer"})
            lesson = self._lesson(db, lesson_id)
            self._class(db, lesson["class_id"], user)
            frozen = self._attendance_roster_frozen(db, lesson_id)
            if not self._attendance_member(db, lesson, student_id, frozen):
                raise AppError(404, "not_enrolled", "The student is not on this attendance roster")
            self._save_attendance_decision(db, user, lesson_id, student_id, present, reason)
            return {"saved": True, "automatic": False, "server_time": self.now()}

    @staticmethod
    def _safe_capture_reason(latest):
        if not latest or "result_json" not in latest.keys() or not latest["result_json"]:
            return None
        try:
            result = json.loads(latest["result_json"])
        except Exception:
            return None
        if not isinstance(result, dict):
            return None
        rule = result.get("backend_decision_rule")
        allowed = ("Distance more than 200m", "Location permission denied")
        if isinstance(rule, dict) and rule.get("geofence_reason") in allowed:
            return rule["geofence_reason"]
        if result.get("reason") in allowed:
            return result["reason"]
        return None

    @staticmethod
    def _attendance_summary(student, attempts, manual, lesson, frozen, review, *, review_reason=None, armed=False):
        submitted = [item for item in attempts if item["received_at"] is not None]
        relevant_attempts = submitted if frozen and submitted else attempts
        latest = relevant_attempts[-1] if relevant_attempts else None
        # Preserve pre-schema4 audited per-capture decisions when upgrading.
        old_manual = [json.loads(item["manual_json"]) for item in attempts if item["manual_json"]]
        if old_manual:
            previous = max(old_manual, key=lambda value: value["recorded_at"])
            if manual is None or previous["recorded_at"] > manual["recorded_at"]:
                manual = previous
        verified = [item for item in attempts if item["status"] == "verified"]
        status, basis, decided = "not_submitted", None, None
        if manual is not None:
            status, basis, decided = ("present" if manual["present"] else "absent"), "lecturer", manual["recorded_at"]
        elif verified:
            status, basis, decided = "present", "automatic", verified[0]["completed_at"]
        elif frozen and not submitted:
            status, basis, decided = "absent", "no_submission", lesson["closed_at"]
        elif latest:
            status = "pending" if latest["status"] in {"reserved", "queued", "processing"} else "review_required"
        latest_capture_reason = AuthService._safe_capture_reason(latest)
        return {"student_id": student["id"], "login_name": student["login_name"], "display_name": student["display_name"],
                "account_active": bool(student["active"]), "attendance": status, "basis": basis,
                "decision_at": decided, "manual_reason": manual["reason"] if manual else None,
                "latest_capture_status": latest["status"] if latest else None,
                "latest_capture_reason": latest_capture_reason,
                "latest_capture_id": latest["id"] if latest else None, "attempt_count": len(attempts),
                "submitted_capture_count": len(submitted),
                "review_requested_at": review["requested_at"] if review else None,
                "review_resolved_at": review["resolved_at"] if review else None,
                "review_reason": review_reason,
                "armed_in_lesson": bool(armed or len(attempts) > 0),
                "can_request_review": lesson["state"] == "closed" and status in {"absent", "review_required"} and review is None}

    def lesson_attendance(self, actor, lesson_id):
        self._cleanup_if_needed()
        with self.store.connection() as db:
            user = self._authorized(db, actor, {"admin", "lecturer"})
            lesson = self._lesson(db, lesson_id)
            self._class(db, lesson["class_id"], user)
            frozen = self._attendance_roster_frozen(db, lesson_id)
            history = {}
            for attempt in db.execute(_ATTENDANCE_ATTEMPTS + " WHERE r.lesson_id=? ORDER BY a.created_at,a.id", (lesson_id,)):
                history.setdefault(attempt["user_id"], []).append(attempt)
            decisions = {row["student_id"]: row for row in db.execute("SELECT * FROM attendance_decisions WHERE lesson_id=?", (lesson_id,))}
            reviews = {row["student_id"]: row for row in db.execute("SELECT * FROM attendance_review_requests WHERE lesson_id=?", (lesson_id,))}
            armed_ids = {row[0] for row in db.execute("SELECT DISTINCT q.user_id FROM capture_readiness q JOIN capture_rounds r ON r.id=q.round_id WHERE r.lesson_id=?", (lesson_id,))}
            review_notes = {row["actor_id"]: row["reason"] for row in db.execute("SELECT actor_id, reason FROM audit WHERE action='request_attendance_review' AND target_id=? ORDER BY id", (lesson_id,)) if row["actor_id"] and row["reason"] and row["reason"] not in {"--", "Student requested lecturer review of closed-session absence"}}
            if frozen:
                roster = db.execute("SELECT u.* FROM users u JOIN lesson_attendance_roster m ON u.id=m.student_id "
                                    "WHERE m.lesson_id=? ORDER BY u.login_name", (lesson_id,))
            elif lesson["state"] == "closed":
                roster = db.execute(f"SELECT u.* FROM users u JOIN ({_ATTENDANCE_MEMBERS}) m "
                                    "ON u.id=m.student_id ORDER BY u.login_name", (lesson["class_id"], lesson_id, lesson_id))
            else:
                roster = db.execute("SELECT u.* FROM users u JOIN enrolments e ON u.id=e.student_id "
                                    "WHERE e.class_id=? ORDER BY u.login_name", (lesson["class_id"],))
            students = []
            for student in roster:
                sid = student["id"]
                students.append(self._attendance_summary(
                    student, history.get(sid, []), decisions.get(sid), lesson, frozen, reviews.get(sid),
                    review_reason=review_notes.get(sid), armed=(sid in armed_ids)
                ))
            return {"lesson": self._lesson_view(lesson, db=db), "students": students,
                    "counts": {name: sum(row["attendance"] == name for row in students) for name in ("present", "absent", "not_submitted", "pending", "review_required")},
                    "roster_scope": "closed_lesson_roster" if frozen else "current_class_roster", "server_time": self.now()}

    def _student_attendance(self, db, student, lesson):
        lesson_id, student_id = lesson["id"], student["id"]
        frozen = self._attendance_roster_frozen(db, lesson_id)
        if not self._attendance_member(db, lesson, student_id, frozen):
            raise AppError(403, "not_enrolled", "This account is not on this attendance roster")
        attempts = list(db.execute(_ATTENDANCE_ATTEMPTS + " WHERE r.lesson_id=? AND a.user_id=? ORDER BY a.created_at,a.id", (lesson_id, student_id)))
        manual = db.execute("SELECT * FROM attendance_decisions WHERE lesson_id=? AND student_id=?", (lesson_id, student_id)).fetchone()
        review = db.execute("SELECT * FROM attendance_review_requests WHERE lesson_id=? AND student_id=?", (lesson_id, student_id)).fetchone()
        armed = bool(db.execute("SELECT 1 FROM capture_readiness q JOIN capture_rounds r ON r.id=q.round_id WHERE r.lesson_id=? AND q.user_id=? LIMIT 1", (lesson_id, student_id)).fetchone())
        note_row = db.execute("SELECT reason FROM audit WHERE action='request_attendance_review' AND target_id=? AND actor_id=? ORDER BY id DESC LIMIT 1", (lesson_id, student_id)).fetchone()
        review_reason = note_row["reason"] if note_row and note_row["reason"] and note_row["reason"] not in {"--", "Student requested lecturer review of closed-session absence"} else None
        return self._attendance_summary(student, attempts, manual, lesson, frozen, review, review_reason=review_reason, armed=armed)

    def student_attendance(self, actor, lesson_id):
        self._cleanup_if_needed()
        with self.store.connection() as db:
            student = self._authorized(db, actor, {"student"})
            lesson = self._lesson(db, lesson_id)
            summary = self._student_attendance(db, student, lesson)
            return {"lesson": self._lesson_view(lesson, db=db), "attendance": summary, "server_time": self.now()}

    def request_attendance_review(self, actor, lesson_id: str, reason: str = ""):
        clean_reason = checked_reason(reason)
        with self.store.transaction() as db:
            student = self._authorized(db, actor, {"student"})
            lesson = self._lesson(db, lesson_id)
            summary = self._student_attendance(db, student, lesson)
            if summary["review_requested_at"] is None:
                if not summary["can_request_review"]:
                    raise AppError(409, "attendance_review_unavailable", "You can request a review for an absence after the lesson closes")
                now = self.now()
                db.execute("INSERT INTO attendance_review_requests(lesson_id,student_id,requested_at) VALUES(?,?,?)",
                           (lesson_id, student["id"], now))
                audit_reason = clean_reason if clean_reason != "--" else "Student requested lecturer review of closed-session absence"
                self._audit(db, student["id"], "request_attendance_review", lesson_id, audit_reason)
                summary.update(review_requested_at=now, can_request_review=False, review_reason=None if clean_reason == "--" else clean_reason)
            return {"lesson": self._lesson_view(lesson, db=db), "attendance": summary, "server_time": self.now()}

    @staticmethod
    def _attendance_date_start(value):
        if value is None:
            return None
        try:
            parsed = date.fromisoformat(value)
            if value != parsed.isoformat():
                raise ValueError
        except (TypeError, ValueError):
            raise AppError(422, "invalid_attendance_date", "Enter a date in YYYY-MM-DD format") from None
        return datetime.combine(parsed, datetime_time.min, tzinfo=_ATTENDANCE_DATE_ZONE).timestamp()

    def attendance_history(self, actor, start_date=None, end_date=None):
        start, end = self._attendance_date_start(start_date), self._attendance_date_start(end_date)
        if start is not None and end is not None and start > end:
            raise AppError(422, "invalid_attendance_date", "The start date must be on or before the end date")
        date_clause, date_values = "", []
        if start is not None:
            date_clause += " AND l.created_at>=?"
            date_values.append(start)
        if end is not None:
            date_clause += " AND l.created_at<?"
            date_values.append(end + 86400)

        self._cleanup_if_needed()
        with self.store.connection() as db:
            student = self._authorized(db, actor, {"student"})
            student_id = student["id"]
            lessons = list(db.execute(
                "SELECT l.*,c.name AS class_name,CASE WHEN s.lesson_id IS NULL THEN 0 ELSE 1 END AS frozen "
                "FROM lessons l JOIN classes c ON c.id=l.class_id "
                "LEFT JOIN lesson_attendance_snapshots s ON s.lesson_id=l.id "
                "WHERE l.state='closed' AND (EXISTS(SELECT 1 FROM lesson_attendance_roster m "
                "WHERE m.lesson_id=l.id AND m.student_id=?) OR (s.lesson_id IS NULL AND ("
                "EXISTS(SELECT 1 FROM attendance_decisions d WHERE d.lesson_id=l.id AND d.student_id=?) OR "
                "EXISTS(SELECT 1 FROM capture_attempts a JOIN capture_rounds r ON r.id=a.round_id "
                f"WHERE r.lesson_id=l.id AND a.user_id=? AND {_ATTENDANCE_EVIDENCE}))))"
                + date_clause + " ORDER BY l.created_at DESC,l.id DESC LIMIT ?",
                (student_id, student_id, student_id, *date_values, _ATTENDANCE_HISTORY_LIMIT + 1),
            ))
            if not lessons:
                return {"entries": [], "truncated": False, "server_time": self.now()}

            visible = lessons[:_ATTENDANCE_HISTORY_LIMIT]
            bounds = ",".join("?" for _ in visible)
            keys = (student_id, *(lesson["id"] for lesson in visible))
            history = {}
            for attempt in db.execute(
                _ATTENDANCE_ATTEMPTS + f" WHERE a.user_id=? AND r.lesson_id IN ({bounds}) ORDER BY a.created_at,a.id", keys,
            ):
                history.setdefault(attempt["lesson_id"], []).append(attempt)
            decisions = {row["lesson_id"]: row for row in db.execute(
                f"SELECT * FROM attendance_decisions WHERE student_id=? AND lesson_id IN ({bounds})", keys)}
            reviews = {row["lesson_id"]: row for row in db.execute(
                f"SELECT * FROM attendance_review_requests WHERE student_id=? AND lesson_id IN ({bounds})", keys)}
            armed_lesson_ids = {row[0] for row in db.execute(
                f"SELECT DISTINCT r.lesson_id FROM capture_readiness q JOIN capture_rounds r ON r.id=q.round_id WHERE q.user_id=? AND r.lesson_id IN ({bounds})", keys)}
            review_notes = {row["target_id"]: row["reason"] for row in db.execute(
                f"SELECT target_id, reason FROM audit WHERE action='request_attendance_review' AND actor_id=? AND target_id IN ({bounds}) ORDER BY id", keys)
                if row["target_id"] and row["reason"] and row["reason"] not in {"--", "Student requested lecturer review of closed-session absence"}}
            feats = self.features(db=db)
            entries = []
            for lesson in visible:
                lid = lesson["id"]
                summary = self._attendance_summary(
                    student, history.get(lid, []), decisions.get(lid),
                    lesson, bool(lesson["frozen"]), reviews.get(lid),
                    review_reason=review_notes.get(lid), armed=(lid in armed_lesson_ids)
                )
                entries.append({"lesson": self._lesson_view(lesson, features=feats), "attendance": summary})
            return {"entries": entries, "truncated": len(lessons) > _ATTENDANCE_HISTORY_LIMIT, "server_time": self.now()}

    def _receipt_access(self, db, context, capture_id, receipt_token):
        row = self._attempt(db, capture_id)
        user = self._user(db, row["user_id"])
        if not isinstance(receipt_token, str) or not row["receipt_token"] or not hmac.compare_digest(digest(receipt_token), digest(row["receipt_token"])) or row["receipt_expires_at"] <= self.now() or row["browser_id"] != context["id"] or not user["active"] or user["generation"] != row["generation"] or not user["key_jwk"]:
            raise AppError(403, "receipt_unavailable", "The restricted capture receipt is unavailable; sign in again or contact the lecturer")
        return row, user

    def result_challenge(self, context, capture_id, receipt_token):
        self._capture_enabled()
        with self.store.transaction() as db:
            self._capture_cleanup(db)
            row, user = self._receipt_access(db, context, capture_id, receipt_token)
            if db.execute("SELECT COUNT(*) FROM capture_result_proofs").fetchone()[0] >= 256:
                raise AppError(429, "capture_capacity", "Too many pending receipt proofs; retry shortly")
            db.execute("DELETE FROM capture_result_proofs WHERE attempt_id=?", (capture_id,))
            proof_id, expiry = uuid.uuid4().hex, min(self.now() + 60, row["receipt_expires_at"])
            payload = canonical({"protocol": "attendance-capture-result-v1", "action": "capture_result", "nonce": token(),
                                 "capture_id": capture_id, "user_id": user["id"], "browser_id": context["id"],
                                 "credential_generation": user["generation"], "public_key_fingerprint": user["key_fingerprint"],
                                 "origin": self.config.origin, "expires_at": expiry})
            db.execute("INSERT INTO capture_result_proofs VALUES(?,?,?,?,NULL)", (proof_id, capture_id, payload, expiry))
            return {"challenge_id": proof_id, "payload_b64": b64encode(payload), "expires_at": expiry, "server_time": self.now()}

    def result_with_proof(self, context, capture_id, receipt_token, challenge_id, signature):
        self._capture_enabled()
        with self.store.transaction() as db:
            row, user = self._receipt_access(db, context, capture_id, receipt_token)
            proof = db.execute("SELECT * FROM capture_result_proofs WHERE id=? AND attempt_id=?", (challenge_id, capture_id)).fetchone()
            if proof is None or proof["consumed_at"] is not None or proof["expires_at"] <= self.now() or not verify_proof(json.loads(user["key_jwk"]), proof["nonce_payload"], signature):
                raise AppError(401, "invalid_capture_proof", "The enrolled browser's result proof was not accepted")
            db.execute("UPDATE capture_result_proofs SET consumed_at=? WHERE id=?", (self.now(), challenge_id))
            return {"capture": self._capture_view(row), "server_time": self.now()}

    def process_one_capture(self):
        if not self.config.capture_enabled or not self.runtime_availability()["available"] or not self._processing_lock.acquire(blocking=False):
            return False
        try:
            with self.store.transaction() as db:
                self._capture_cleanup(db)
                db.execute("UPDATE capture_attempts SET status='queued',lease_token=NULL,lease_until=NULL WHERE status='processing' AND lease_until<=?", (self.now(),))
                row = db.execute("SELECT * FROM capture_attempts WHERE status='queued' AND wav_bytes IS NOT NULL ORDER BY received_at,id LIMIT 1").fetchone()
                if row is None:
                    return False
                capture_id, audio, lease = row["id"], row["wav_bytes"], uuid.uuid4().hex
                db.execute("UPDATE capture_attempts SET status='processing',lease_token=?,lease_until=? WHERE id=?", (lease, self.now() + 60, capture_id))
            try:
                value = self.capture_runtime.process(bytes(audio))
                if not isinstance(value, dict):
                    raise ValueError("Invalid runtime result")
                result = {name: value.get(name) for name in ("status", "predicted_code", "min_score_raw", "metadata", "model_bundle_sha256", "operating_rule_sha256")}
                encoded = json.dumps(result, allow_nan=False)
                if len(encoded.encode("utf-8")) > 16384:
                    raise ValueError("Oversized runtime result")
            except Exception:
                result = {"status": "error", "reason": "runtime_failed"}
            with self.store.transaction() as db:
                current = db.execute("SELECT * FROM capture_attempts WHERE id=? AND status='processing' AND lease_token=?", (capture_id, lease)).fetchone()
                if current is None:
                    return True
                user = self._user(db, current["user_id"])
                status = "manual_help"
                try:
                    cutoff = json.loads(current["nonce_payload"]).get("raw_score_cutoff", 0.5)
                    if isinstance(cutoff, bool) or not isinstance(cutoff, (int, float)) or not math.isfinite(cutoff) or not 0 <= cutoff <= 1:
                        raise ValueError("Invalid stored cutoff")
                    result["backend_decision_rule"] = {"raw_score_cutoff": cutoff, "exact_code_required": True,
                                                       "source": "signed_capture_admission"}
                except (TypeError, ValueError, AttributeError):
                    result = {"status": "error", "reason": "invalid_admission_rule"}
                if not user["active"] or user["generation"] != current["generation"]:
                    result = {"status": "error", "reason": "credential_changed"}
                elif result.get("status") in {"incomplete", "ambiguous"}:
                    status = "incomplete"
                elif result.get("status") == "decoded":
                    prediction, score = result.get("predicted_code"), result.get("min_score_raw")
                    ids_ok = all(isinstance(result.get(name), str) and re.fullmatch(r"[a-f0-9]{64}", result[name]) for name in ("model_bundle_sha256", "operating_rule_sha256"))
                    score_ok = isinstance(score, (int, float)) and not isinstance(score, bool) and math.isfinite(score) and 0 <= score <= 1
                    if ids_ok and score_ok and isinstance(prediction, str) and len(prediction) == 4:
                        # Fetch the private comparison target only after blind inference.
                        expected = self._round(db, current["round_id"])["private_code"]
                        status = "verified" if prediction.isascii() and prediction.isdigit() and prediction == expected and score >= cutoff else "not_verified"
                    elif (ids_ok and score_ok and prediction is None and isinstance(result.get("metadata"), dict)
                          and result["metadata"].get("unknown_detected") is True):
                        # Valid unknown output is review evidence, not a corrupt
                        # runtime response. Preserve its model and signal details.
                        result["status"] = "unknown"
                    else:
                        result = {"status": "error", "reason": "invalid_runtime_output"}
                db.execute("UPDATE capture_attempts SET status=?,result_json=?,completed_at=?,lease_token=NULL,lease_until=NULL WHERE id=? AND lease_token=?",
                           (status, json.dumps(result, allow_nan=False), self.now(), capture_id, lease))
            return True
        finally:
            self._processing_lock.release()

    def start_capture_worker(self):
        if not self.config.capture_enabled or (self._worker_thread and self._worker_thread.is_alive()):
            return
        self._worker_stop.clear()
        def run():
            while not self._worker_stop.is_set():
                try:
                    worked = self.process_one_capture()
                except Exception:
                    worked = False
                if not worked:
                    self._worker_stop.wait(0.5)
        self._worker_thread = threading.Thread(target=run, name="attendance-capture-worker", daemon=True)
        self._worker_thread.start()

    def stop_capture_worker(self):
        self._worker_stop.set()
        if self._worker_thread:
            self._worker_thread.join(timeout=5)
