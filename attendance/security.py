from __future__ import annotations

import base64
from collections import deque
from contextlib import contextmanager
import hashlib
import hmac
import re
import secrets
import threading
import time

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerificationError, InvalidHashError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
import rfc8785


class AppError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status, self.code, self.message = status, code, message
        super().__init__(message)


def token() -> str:
    return secrets.token_urlsafe(32)


def digest(value: str | bytes) -> str:
    return hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest()


def b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64decode(value: str, length: int | None = None) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value) or len(value) > 256:
        raise ValueError("Invalid base64url")
    result = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    if (length is not None and len(result) != length) or b64encode(result) != value:
        raise ValueError("Invalid length or noncanonical base64url")
    return result


def canonical(value: dict) -> bytes:
    return rfc8785.dumps(value)


def public_key(jwk: dict) -> tuple[dict, str]:
    try:
        if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" or "d" in jwk:
            raise ValueError("Expected public P-256 key")
        x, y = b64decode(jwk["x"], 32), b64decode(jwk["y"], 32)
        ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
        normalized = {"kty": "EC", "crv": "P-256", "x": b64encode(x), "y": b64encode(y)}
        return normalized, digest(canonical(normalized))
    except (KeyError, TypeError, ValueError) as exc:
        raise AppError(422, "invalid_key", "A valid public P-256 browser key is required") from exc


def verify_proof(jwk: dict | None, payload: bytes, signature: str) -> bool:
    try:
        normalized, _ = public_key(jwk)
        x, y = b64decode(normalized["x"], 32), b64decode(normalized["y"], 32)
        key = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
        raw = b64decode(signature, 64)
        der = utils.encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        key.verify(der, payload, ec.ECDSA(hashes.SHA256()))
        return True
    except (AppError, ValueError, TypeError, InvalidSignature):
        return False


def checked_text(value: str, label: str, maximum: int = 240) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise AppError(422, "invalid_input", f"{label} must be nonempty plain text within {maximum} characters")
    return value.strip()


def checked_reason(value: str, maximum: int = 240) -> str:
    """Optional operator reason; preserve a plain, bounded audit value."""
    if (not isinstance(value, str) or len(value) > maximum
            or any(ord(char) < 32 and char not in "\r\n\t" for char in value)):
        raise AppError(422, "invalid_input", f"Reason must be plain text within {maximum} characters")
    return " ".join(value.split()) or "--"


def login_name(value: str) -> str:
    if isinstance(value, str) and "@" in value:
        return email_address(value)
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,63}", value):
        raise AppError(422, "invalid_input", "Enter a valid email address or an existing account ID")
    return value.lower()


def email_address(value: str) -> str:
    """Conservative ordinary ASCII mailbox syntax, without a school-domain rule."""
    if not isinstance(value, str) or not 3 <= len(value.strip()) <= 254:
        raise AppError(422, "invalid_email", "Enter a valid email address")
    value = value.strip().lower()
    if not value.isascii() or value.count("@") != 1:
        raise AppError(422, "invalid_email", "Enter a valid email address")
    local, domain = value.split("@")
    labels = domain.split(".")
    if (not 1 <= len(local) <= 64 or local.startswith(".") or local.endswith(".") or ".." in local
            or not re.fullmatch(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+", local)
            or len(labels) < 2 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
        raise AppError(422, "invalid_email", "Enter a valid email address")
    return value


def checked_password(value: str) -> str:
    if not isinstance(value, str) or not 12 <= len(value) <= 128 or len(value.encode("utf8")) > 512:
        raise AppError(422, "invalid_password", "Use a password of 12–128 characters")
    return value


class BoundedPasswords:
    def __init__(self):
        self.hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1, hash_len=32, salt_len=16, type=Type.ID)
        self.condition = threading.Condition()
        self.active = 0
        self.waiting = 0

    @contextmanager
    def slot(self, *, deadline=None):
        deadline = time.monotonic() + 40 if deadline is None else deadline
        with self.condition:
            if time.monotonic() >= deadline:
                raise AppError(503, "authentication_busy", "Authentication wait expired; retry shortly")
            if self.active >= 2:
                if self.waiting >= 100:
                    raise AppError(429, "authentication_busy", "Authentication is busy; retry shortly")
                self.waiting += 1
                try:
                    while self.active >= 2:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise AppError(503, "authentication_busy", "Authentication wait expired; retry shortly")
                        self.condition.wait(remaining)
                finally:
                    self.waiting -= 1
            self.active += 1
        try:
            yield
        finally:
            with self.condition:
                self.active -= 1
                self.condition.notify()

    def hash(self, password: str, *, deadline=None) -> str:
        checked_password(password)
        with self.slot(deadline=deadline):
            return self.hasher.hash(password)

    def verify(self, stored: str, password: str, *, deadline=None) -> bool:
        # Login accepts any bounded submitted string, and uses dummy work for unknown accounts.
        if not isinstance(password, str) or len(password) > 128 or len(password.encode("utf8")) > 512:
            return False
        with self.slot(deadline=deadline):
            try:
                return self.hasher.verify(stored, password)
            except (VerificationError, InvalidHashError):
                return False


class RateLimits:
    """Bounded short-lived in-memory rate state; no client IP-header trust."""
    def __init__(self):
        self.lock = threading.Lock()
        self.events: dict[str, deque] = {}

    def _prune(self, now: float):
        for key in list(self.events):
            queue = self.events[key]
            while queue and queue[0] <= now - 60:
                queue.popleft()
            if not queue:
                del self.events[key]

    def check(self, key: str, limit: int, now: float, *, record=True):
        with self.lock:
            self._prune(now)
            queue = self.events.get(key)
            if queue is None:
                if len(self.events) >= 4096:
                    del self.events[next(iter(self.events))]
                if not record:
                    return
                queue = self.events.setdefault(key, deque())
            if len(queue) >= limit:
                raise AppError(429, "rate_limited", "Too many requests; retry shortly")
            if record:
                queue.append(now)

    def failed(self, key: str, now: float):
        with self.lock:
            self._prune(now)
            if key not in self.events and len(self.events) >= 4096:
                del self.events[next(iter(self.events))]
            queue = self.events.setdefault(key, deque())
            if len(queue) < 5:
                queue.append(now)
