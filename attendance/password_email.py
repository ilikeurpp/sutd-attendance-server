"""Email recovery with one-use digests and bounded, non-blocking delivery.

No delivery provider is enabled by default. Codes exist only in the outbound
task's memory and the email; neither codes nor passwords are stored/logged.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
import hashlib
import hmac
import logging
import secrets
import smtplib
import ssl
import threading

from .security import AppError, checked_password, digest, email_address, token


class SMTPResetSender:
    def __init__(self, config):
        self.config = config

    def send_reset(self, recipient, code, expires_in):
        config = self.config
        message = EmailMessage()
        message["From"] = config.smtp_from
        message["To"] = recipient
        message["Subject"] = "Your attendance password reset code"
        message.set_content(f"Your password reset code is: {code}\n\n"
                            "It expires in 10 minutes and can be used once.\n"
                            "If you did not request this, ignore this email.\n"
                            "This code does not register or replace a browser.")
        tls = ssl.create_default_context()
        if config.smtp_mode == "ssl":
            client = smtplib.SMTP_SSL(config.smtp_host, config.smtp_port, timeout=8, context=tls)
        else:
            client = smtplib.SMTP(config.smtp_host, config.smtp_port, timeout=8)
        with client:
            if config.smtp_mode == "starttls":
                client.ehlo()
                client.starttls(context=tls)
                client.ehlo()
            if config.smtp_username:
                client.login(config.smtp_username, config.smtp_password)
            client.send_message(message)


class PasswordRecovery:
    def __init__(self, service, sender=None):
        self.service = service
        self.available = bool(service.config.reset_email_enabled)
        self.sender = sender if sender is not None else SMTPResetSender(service.config)
        self.secret = bytes.fromhex(service.config.password_reset_secret) if self.available else b""
        self._slots = threading.BoundedSemaphore(8)
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="attendance-reset") if self.available else None

    def close(self):
        if self._pool is not None:
            self._pool.shutdown(wait=False, cancel_futures=True)

    def _hash(self, *parts):
        return hmac.new(self.secret, "\0".join(parts).encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def _limit(db, scope, now, *, count, seconds, cooldown=0):
        row = db.execute("SELECT * FROM password_reset_limits WHERE scope_hash=?", (scope,)).fetchone()
        if row and now - row["last_requested"] < cooldown:
            raise AppError(429, "reset_rate_limited", "Wait before requesting another reset code")
        if row and now - row["window_started"] < seconds:
            if row["request_count"] >= count:
                raise AppError(429, "reset_rate_limited", "Too many reset requests; try again later")
            db.execute("UPDATE password_reset_limits SET request_count=request_count+1,last_requested=? WHERE scope_hash=?", (now, scope))
        elif row:
            db.execute("UPDATE password_reset_limits SET window_started=?,request_count=1,last_requested=? WHERE scope_hash=?", (now, now, scope))
        else:
            db.execute("INSERT INTO password_reset_limits VALUES(?,?,1,?)", (scope, now, now))

    def request(self, context, address, ip):
        address = email_address(address)
        if not self.available:
            raise AppError(503, "password_reset_unavailable", "Email password recovery is not available yet")
        if not self._slots.acquire(blocking=False):
            raise AppError(503, "password_reset_unavailable", "Email password recovery is temporarily busy")
        service = self.service
        raw, code, now = token(), f"{secrets.randbelow(1000000):06d}", service.now()
        email_hash = self._hash("email", address)
        try:
            with service.store.transaction() as db:
                db.execute("DELETE FROM password_reset_tokens WHERE expires_at<?", (now - 3600,))
                db.execute("DELETE FROM password_reset_limits WHERE last_requested<?", (now - 86400,))
                self._limit(db, self._hash("email-rate", address), now, count=5, seconds=3600, cooldown=60)
                self._limit(db, self._hash("browser-rate", context["id"]), now, count=10, seconds=900)
                self._limit(db, self._hash("ip-rate", ip), now, count=100, seconds=900)
                if db.execute("SELECT COUNT(*) FROM password_reset_tokens WHERE expires_at>?", (now,)).fetchone()[0] >= 2048:
                    raise AppError(503, "password_reset_unavailable", "Email password recovery is temporarily busy")
                user = db.execute("SELECT * FROM users WHERE login_name=? AND active=1", (address,)).fetchone()
                db.execute("UPDATE password_reset_tokens SET consumed_at=? WHERE email_hash=? AND consumed_at IS NULL", (now, email_hash))
                db.execute("INSERT INTO password_reset_tokens VALUES(?,?,?,?,?,?,?,?,0,NULL)",
                           (digest(raw), email_hash, user["id"] if user else None, context["id"],
                            self._hash("code", raw, code), user["generation"] if user else 0, now, now + 600))
                service._audit(db, None, "password_reset_requested", user["id"] if user else None, "Email recovery requested")
            # Same bounded queue admission for registered and unknown addresses.
            # SMTP never runs on the HTTP response path, avoiding delivery timing
            # as an account-existence signal. Unknown addresses are never mailed.
            self._pool.submit(self._deliver, address if user else None, raw, code)
        except BaseException:
            self._slots.release()
            raise
        return {"request_id": raw, "expires_in": 600, "retry_after_seconds": 60,
                "message": "If the address belongs to an active account, a reset code will be emailed."}

    def _deliver(self, address, raw, code):
        try:
            if address is not None:
                self.sender.send_reset(address, code, 600)
        except Exception as exc:
            try:
                with self.service.store.transaction() as db:
                    db.execute("UPDATE password_reset_tokens SET consumed_at=? WHERE token_hash=? AND consumed_at IS NULL", (self.service.now(), digest(raw)))
                    self.service._audit(db, None, "password_reset_delivery_failed", None, "Email delivery failed; operator configuration requires review")
            except Exception:
                pass
            logging.getLogger("attendance.mail").warning("Reset email delivery failed (%s)", type(exc).__name__)
        finally:
            self._slots.release()

    def complete(self, context, request_id, code, new_password, *, hash_deadline=None):
        if not self.available:
            raise AppError(503, "password_reset_unavailable", "Email password recovery is not available yet")
        if not (isinstance(code, str) and len(code) == 6 and code.isdigit() and code.isascii()):
            raise AppError(400, "invalid_reset_code", "The reset code was not accepted; request a new code if needed")
        checked_password(new_password)
        service = self.service
        key, now = digest(request_id), service.now()
        accepted, expected_generation, user_id = False, None, None
        with service.store.transaction() as db:
            row = db.execute("SELECT * FROM password_reset_tokens WHERE token_hash=?", (key,)).fetchone()
            usable = bool(row and row["browser_id"] == context["id"] and row["consumed_at"] is None
                          and row["expires_at"] > now and row["attempts"] < 5)
            if usable:
                # Commit failed attempts before raising, rather than rolling them
                # back with an exception from inside the transaction.
                db.execute("UPDATE password_reset_tokens SET attempts=attempts+1 WHERE token_hash=?", (key,))
                matches = hmac.compare_digest(row["code_hash"], self._hash("code", request_id, code))
                user = db.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone() if row["user_id"] else None
                if matches and user and user["active"] and user["generation"] == row["generation"]:
                    accepted, expected_generation, user_id = True, user["generation"], user["id"]
        if not accepted:
            raise AppError(400, "invalid_reset_code", "The reset code was not accepted; request a new code if needed")
        password_hash = service.passwords.hash(new_password, deadline=hash_deadline)
        with service.store.transaction() as db:
            row = db.execute("SELECT * FROM password_reset_tokens WHERE token_hash=?", (key,)).fetchone()
            user = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
            if (not row or row["consumed_at"] is not None or row["expires_at"] <= service.now()
                    or not user or not user["active"] or user["generation"] != expected_generation):
                raise AppError(400, "invalid_reset_code", "The reset code was not accepted; request a new code if needed")
            db.execute("UPDATE password_reset_tokens SET consumed_at=? WHERE user_id=? AND consumed_at IS NULL", (service.now(), user_id))
            service._revoke(db, user_id)
            db.execute("UPDATE users SET password_hash=?,generation=generation+1,updated_at=? WHERE id=?", (password_hash, service.now(), user_id))
            service._audit(db, user_id, "password_reset_completed", user_id, "One-time emailed recovery code accepted; registered browser retained")
        return {"password_reset": True, "sign_in_required": True}
