from __future__ import annotations

from dataclasses import dataclass, field
import math
import os
import re
from pathlib import Path
from urllib.parse import urlsplit


@dataclass(frozen=True)
class AppConfig:
    origin: str
    database_path: Path
    development_http: bool = False
    web_dir: Path | None = None
    session_seconds: int = 1800
    account_switch_seconds: int = 300
    challenge_seconds: int = 60
    invitation_seconds: None = None
    browser_seconds: int = 365 * 24 * 3600
    capture_enabled: bool = False
    playback_mode: str = "disabled"
    alsa_device: str = "default"
    capture_queue_limit: int = 100
    capture_storage_limit_bytes: int = 128 * 1024 * 1024
    model_bundle_manifest: Path | None = None
    model_manifest_sha256: str | None = None
    model_backend: str = "onnx"
    min_score_raw: float = 0.5
    database_url: str | None = field(default=None, repr=False)
    database_require_tls: bool = True
    capture_v2_enabled: bool = False
    capture_v2_storage_ready: bool = False
    capture_v2_storage_bytes: int = 4 * 1024 * 1024 * 1024
    capture_v2_model_id: str | None = None
    capture_v2_rule_id: str | None = None
    capture_v2_device_id: str = "pi-classroom-01"
    capture_v2_device_ids: tuple[str, ...] = ()
    capture_v2_wait_seconds: int = 300
    capture_v2_upload_seconds: int = 180
    capture_v2_tail_seconds: float = .5
    capture_v2_min_score_raw: float = .5
    reset_email_enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_mode: str = "starttls"
    smtp_from: str = ""
    smtp_username: str | None = field(default=None, repr=False)
    smtp_password: str | None = field(default=None, repr=False)
    password_reset_secret: str | None = field(default=None, repr=False)

    def __post_init__(self):
        if type(self.reset_email_enabled) is not bool:
            raise ValueError("Choose an explicit email-recovery flag")
        if self.reset_email_enabled:
            from .security import email_address
            if (not isinstance(self.smtp_host, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", self.smtp_host)
                    or type(self.smtp_port) is not int or not 1 <= self.smtp_port <= 65535
                    or self.smtp_mode not in {"starttls", "ssl"}
                    or bool(self.smtp_username) != bool(self.smtp_password)
                    or not isinstance(self.password_reset_secret, str)
                    or not re.fullmatch(r"[a-fA-F0-9]{64}", self.password_reset_secret)):
                raise ValueError("Email recovery requires TLS SMTP settings and a private 32-byte hex reset secret")
            object.__setattr__(self, "smtp_from", email_address(self.smtp_from))
        if (type(self.capture_v2_enabled) is not bool or type(self.capture_v2_storage_ready) is not bool
                or type(self.capture_v2_storage_bytes) is not int or not 33554432 <= self.capture_v2_storage_bytes <= 68719476736
                or type(self.capture_v2_wait_seconds) is not int or not 1 <= self.capture_v2_wait_seconds <= 300
                or type(self.capture_v2_upload_seconds) is not int or not 1 <= self.capture_v2_upload_seconds <= 600
                or type(self.capture_v2_tail_seconds) not in (int,float) or not math.isfinite(self.capture_v2_tail_seconds) or not 0 <= self.capture_v2_tail_seconds <= 5
                or type(self.capture_v2_min_score_raw) not in (int,float) or not math.isfinite(self.capture_v2_min_score_raw) or not 0 <= self.capture_v2_min_score_raw <= 1):
            raise ValueError("Choose bounded capture v2 resource/timing/raw-score settings")
        for value in (self.capture_v2_model_id, self.capture_v2_rule_id):
            if value is not None and (not isinstance(value,str) or not re.fullmatch(r"[a-f0-9]{64}", value)):
                raise ValueError("Capture v2 identity must be an actual SHA256")
        raw_ids = self.capture_v2_device_ids if self.capture_v2_device_ids else self.capture_v2_device_id
        if isinstance(raw_ids, str):
            parts = [part.strip() for part in raw_ids.split(",")]
            if not parts or any(not part for part in parts):
                raise ValueError("Invalid capture v2 classroom device ID")
        elif isinstance(raw_ids, (tuple, list)):
            parts = [part.strip() if isinstance(part, str) else "" for part in raw_ids]
            if not parts or any(not part for part in parts):
                raise ValueError("Invalid capture v2 classroom device ID")
        else:
            raise ValueError("Invalid capture v2 classroom device ID")
        seen_ids: list[str] = []
        for item in parts:
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", item):
                raise ValueError("Invalid capture v2 classroom device ID")
            if item not in seen_ids:
                seen_ids.append(item)
        object.__setattr__(self, "capture_v2_device_ids", tuple(seen_ids))
        object.__setattr__(self, "capture_v2_device_id", seen_ids[0])
        parsed = urlsplit(self.origin)
        if (parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"", "/"}):
            raise ValueError("ATTENDANCE_ORIGIN must be one exact HTTP(S) origin without a path or credentials")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("Invalid origin port") from exc
        host = parsed.hostname.lower()
        if parsed.scheme == "http" and not (self.development_http and host in {"127.0.0.1", "localhost", "::1"}):
            raise ValueError("Production requires HTTPS; HTTP is only an explicit loopback development exception")
        if self.development_http and (parsed.scheme != "http" or host not in {"127.0.0.1", "localhost", "::1"}):
            raise ValueError("Development HTTP must use a loopback HTTP origin")
        if any(ord(c) > 127 for c in host):
            raise ValueError("Use a normalized ASCII hostname")
        host_part = f"[{host}]" if ":" in host else host
        if port is not None and port != (443 if parsed.scheme == "https" else 80):
            host_part += f":{port}"
        origin = f"{parsed.scheme}://{host_part}"
        object.__setattr__(self, "origin", origin)
        database_path = Path(self.database_path).expanduser().resolve()
        web_dir = Path(self.web_dir).resolve() if self.web_dir else Path(__file__).resolve().parents[1] / "web"
        if database_path == web_dir or database_path.is_relative_to(web_dir):
            raise ValueError("The database must be outside the public web directory")
        object.__setattr__(self, "database_path", database_path)
        object.__setattr__(self, "web_dir", web_dir)
        if self.database_url is not None:
            database = urlsplit(self.database_url)
            if (database.scheme not in {"postgres", "postgresql"} or not database.hostname
                    or not database.username or not database.password or database.path in {"", "/"}
                    or database.fragment):
                raise ValueError("DATABASE_URL must identify a PostgreSQL database; its value is private")
            if not self.database_require_tls and not (self.development_http and database.hostname in {"127.0.0.1", "localhost", "::1"}):
                raise ValueError("Only explicit loopback development may disable database TLS")
        if self.playback_mode not in {"disabled", "browser_development", "pi_alsa"}:
            raise ValueError("Playback mode must be disabled, browser_development or pi_alsa")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_,:=.\-]{0,79}", self.alsa_device):
            raise ValueError("Choose one explicit ALSA device name")
        if self.playback_mode == "pi_alsa" and not (self.capture_enabled or self.capture_v2_enabled):
            raise ValueError("Pi playback requires enabled capture")
        if self.playback_mode == "browser_development" and (not self.capture_enabled or host not in {"127.0.0.1", "localhost", "::1"}):
            raise ValueError("Browser development playback requires enabled capture at a loopback origin")
        if not 1 <= self.capture_queue_limit <= 100 or not 1152044 <= self.capture_storage_limit_bytes <= 128 * 1024 * 1024:
            raise ValueError("Capture queue/storage limits exceed the bounded prototype configuration")
        model_options = (self.model_bundle_manifest, self.model_manifest_sha256)
        if isinstance(self.min_score_raw, bool) or not isinstance(self.min_score_raw, (int, float)) or not math.isfinite(self.min_score_raw) or not 0 <= self.min_score_raw <= 1:
            raise ValueError("Raw score cutoff must be a finite number from 0 to 1; it is not a probability")
        if self.model_backend != "onnx":
            raise ValueError("This application uses the ONNX receiver")
        if any(value is not None for value in model_options):
            if not self.capture_enabled or any(value is None for value in model_options) or not re.fullmatch(r"[a-f0-9]{64}", self.model_manifest_sha256 or ""):
                raise ValueError("Model configuration requires enabled capture, manifest path and exact SHA256")
            object.__setattr__(self, "model_bundle_manifest", Path(self.model_bundle_manifest).expanduser().resolve())
        if (self.session_seconds, self.account_switch_seconds, self.challenge_seconds) != (1800, 300, 60) or self.invitation_seconds is not None:
            raise ValueError("Lifetimes are fixed: sessions 1800s, account switching 300s, proofs 60s; invitations have no time expiry")

    @property
    def secure_cookies(self) -> bool:
        return not self.development_http

    def cookie_name(self, purpose: str) -> str:
        return ("__Host-aa-" if self.secure_cookies else "aa-") + purpose

    @property
    def allowed_hosts(self) -> set[str]:
        parsed = urlsplit(self.origin)
        default = 443 if parsed.scheme == "https" else 80
        return {parsed.netloc, f"{parsed.netloc}:{default}"} if parsed.port is None else {parsed.netloc}

    @classmethod
    def from_env(cls) -> "AppConfig":
        origin = os.environ.get("ATTENDANCE_ORIGIN", "")
        if not origin:
            raise ValueError("Set ATTENDANCE_ORIGIN to the approved HTTPS origin (or explicit loopback development origin)")
        root = Path(__file__).resolve().parents[1]
        return cls(origin=origin, database_path=Path(os.environ.get("ATTENDANCE_DB", root / "private" / "attendance.sqlite3")),
                   reset_email_enabled=os.environ.get("ATTENDANCE_RESET_EMAIL_ENABLED") == "1",
                   smtp_host=os.environ.get("ATTENDANCE_SMTP_HOST", ""),
                   smtp_port=int(os.environ.get("ATTENDANCE_SMTP_PORT", "587")),
                   smtp_mode=os.environ.get("ATTENDANCE_SMTP_MODE", "starttls"),
                   smtp_from=os.environ.get("ATTENDANCE_SMTP_FROM", ""),
                   smtp_username=os.environ.get("ATTENDANCE_SMTP_USERNAME") or None,
                   smtp_password=os.environ.get("ATTENDANCE_SMTP_PASSWORD") or None,
                   password_reset_secret=os.environ.get("ATTENDANCE_PASSWORD_RESET_SECRET") or None,
                   capture_v2_enabled=os.environ.get("ATTENDANCE_V2_ENABLED") == "1",
                   capture_v2_storage_ready=os.environ.get("ATTENDANCE_V2_STORAGE_READY") == "1",
                   capture_v2_storage_bytes=int(os.environ.get("ATTENDANCE_V2_STORAGE_BYTES", str(4*1024*1024*1024))),
                   capture_v2_model_id=os.environ.get("ATTENDANCE_V2_MODEL_ID") or None,
                   capture_v2_rule_id=os.environ.get("ATTENDANCE_V2_RULE_ID") or None,
                   capture_v2_device_id=os.environ.get("ATTENDANCE_PI_DEVICE_ID", "pi-classroom-01"),
                   capture_v2_wait_seconds=int(os.environ.get("ATTENDANCE_V2_WAIT_SECONDS", "300")),
                   capture_v2_upload_seconds=int(os.environ.get("ATTENDANCE_V2_UPLOAD_SECONDS", "180")),
                   capture_v2_tail_seconds=float(os.environ.get("ATTENDANCE_V2_TAIL_SECONDS", "0.5")),
                   capture_v2_min_score_raw=float(os.environ.get("ATTENDANCE_V2_MIN_SCORE_RAW", "0.5")),
                   database_url=os.environ.get("DATABASE_URL") or None,
                   development_http=os.environ.get("ATTENDANCE_DEV_HTTP") == "1",
                   web_dir=Path(os.environ["ATTENDANCE_WEB_DIR"]) if os.environ.get("ATTENDANCE_WEB_DIR") else None,
                   capture_enabled=os.environ.get("ATTENDANCE_CAPTURE_ENABLED") == "1",
                   playback_mode=os.environ.get("ATTENDANCE_PLAYBACK_MODE", "disabled"),
                   alsa_device=os.environ.get("ATTENDANCE_ALSA_DEVICE", "default"),
                   model_bundle_manifest=Path(os.environ["ATTENDANCE_MODEL_MANIFEST"]) if os.environ.get("ATTENDANCE_MODEL_MANIFEST") else None,
                   model_manifest_sha256=os.environ.get("ATTENDANCE_MODEL_MANIFEST_SHA256") or None,
                   model_backend=os.environ.get("ATTENDANCE_MODEL_BACKEND", "onnx"),
                   min_score_raw=float(os.environ.get("ATTENDANCE_MIN_SCORE_RAW", "0.5")))
