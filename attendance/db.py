from __future__ import annotations

from contextlib import contextmanager
import os
import sqlite3

from .config import AppConfig


def wal_runtime_fixed(version: str) -> bool:
    """Known upstream fixes; no unchecked boolean attestation bypass."""
    parts = tuple(int(x) for x in version.split(".")[:3])
    return parts >= (3, 51, 3) or ((3, 50, 7) <= parts < (3, 51, 0)) or ((3, 44, 6) <= parts < (3, 45, 0))


SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version(version INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS users(
 id TEXT PRIMARY KEY, login_name TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('student','lecturer','admin')), active INTEGER NOT NULL DEFAULT 1 CHECK(active IN(0,1)),
 password_hash TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1,
 key_jwk TEXT, key_fingerprint TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS active_key_unique ON users(key_fingerprint) WHERE key_fingerprint IS NOT NULL AND active=1;
CREATE TABLE IF NOT EXISTS browsers(id TEXT PRIMARY KEY, csrf_hash TEXT NOT NULL, expires_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS browser_cooldowns(
 browser_id TEXT PRIMARY KEY REFERENCES browsers(id), user_id TEXT NOT NULL REFERENCES users(id),
 claimed_at REAL NOT NULL, locked_until REAL NOT NULL CHECK(locked_until>claimed_at)
);
CREATE TABLE IF NOT EXISTS invitations(
 token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), generation INTEGER NOT NULL,
 expires_at REAL NOT NULL, consumed_at REAL
);
CREATE TABLE IF NOT EXISTS sessions(
 token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), browser_id TEXT NOT NULL REFERENCES browsers(id),
 generation INTEGER NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL, revoked_at REAL
);
CREATE INDEX IF NOT EXISTS session_browser ON sessions(browser_id);
CREATE TABLE IF NOT EXISTS classes(
 id TEXT PRIMARY KEY, name TEXT NOT NULL, lecturer_id TEXT NOT NULL REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS enrolments(
 class_id TEXT NOT NULL REFERENCES classes(id), student_id TEXT NOT NULL REFERENCES users(id), PRIMARY KEY(class_id,student_id)
);
CREATE TABLE IF NOT EXISTS lessons(
 id TEXT PRIMARY KEY, class_id TEXT NOT NULL REFERENCES classes(id), title TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN('open','closed')), created_at REAL NOT NULL, closed_at REAL,
 created_by TEXT NOT NULL REFERENCES users(id)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_class_lesson ON lessons(class_id) WHERE state='open';
CREATE TABLE IF NOT EXISTS browser_locks(
 browser_id TEXT NOT NULL REFERENCES browsers(id), lesson_id TEXT NOT NULL REFERENCES lessons(id),
 user_id TEXT NOT NULL REFERENCES users(id), created_at REAL NOT NULL, PRIMARY KEY(browser_id,lesson_id)
);
CREATE TABLE IF NOT EXISTS challenges(
 token_hash TEXT PRIMARY KEY, user_id TEXT, login_name TEXT NOT NULL, action TEXT NOT NULL,
 browser_id TEXT NOT NULL REFERENCES browsers(id), generation INTEGER NOT NULL, lesson_id TEXT,
 public_jwk TEXT, fingerprint TEXT NOT NULL, payload BLOB NOT NULL, expires_at REAL NOT NULL, consumed_at REAL
);
CREATE INDEX IF NOT EXISTS challenge_browser ON challenges(browser_id);
CREATE TABLE IF NOT EXISTS audit(
 id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT, action TEXT NOT NULL, target_id TEXT,
 reason TEXT NOT NULL, created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_action_target ON audit(action,target_id);
CREATE TABLE IF NOT EXISTS audit_deletions(
 event_id BIGINT PRIMARY KEY REFERENCES audit(id), deleted_by TEXT NOT NULL REFERENCES users(id),
 deleted_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_deleted_order ON audit_deletions(deleted_at,event_id);
CREATE TABLE IF NOT EXISTS capture_rounds(
 id TEXT PRIMARY KEY, lesson_id TEXT NOT NULL REFERENCES lessons(id), private_code TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN('prepared','started','closed')),
 created_at REAL NOT NULL, expires_at REAL NOT NULL, started_at REAL, upload_deadline REAL,
 playback_claimed_at REAL, playback_mode TEXT NOT NULL, created_by TEXT NOT NULL REFERENCES users(id),
 UNIQUE(lesson_id,private_code)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_capture_round ON capture_rounds(lesson_id) WHERE state!='closed';
CREATE TABLE IF NOT EXISTS capture_readiness(
 round_id TEXT NOT NULL REFERENCES capture_rounds(id), user_id TEXT NOT NULL REFERENCES users(id),
 browser_id TEXT NOT NULL, generation INTEGER NOT NULL, sample_rate INTEGER NOT NULL,
 observed_frames INTEGER NOT NULL, ready_until REAL NOT NULL, eligible INTEGER NOT NULL DEFAULT 0,
 updated_at REAL NOT NULL, PRIMARY KEY(round_id,user_id)
);
CREATE TABLE IF NOT EXISTS capture_attempts(
 id TEXT PRIMARY KEY, round_id TEXT NOT NULL REFERENCES capture_rounds(id), user_id TEXT NOT NULL REFERENCES users(id),
 browser_id TEXT NOT NULL, generation INTEGER NOT NULL, session_id TEXT NOT NULL,
 pcm_sha256 TEXT, sample_rate INTEGER, sample_count INTEGER,
 challenge_id TEXT, nonce_payload BLOB, proof_expires_at REAL,
 signature_hash TEXT, wav_hash TEXT, wav_bytes BLOB,
 status TEXT NOT NULL CHECK(status IN('reserved','queued','processing','verified','not_verified','incomplete','manual_help')),
 received_at REAL, receipt_token TEXT, receipt_expires_at REAL,
 lease_token TEXT, lease_until REAL, result_json TEXT, manual_json TEXT,
 created_at REAL NOT NULL, completed_at REAL, UNIQUE(round_id,user_id)
);
CREATE INDEX IF NOT EXISTS capture_queue ON capture_attempts(status,received_at);
CREATE TABLE IF NOT EXISTS capture_result_proofs(
 id TEXT PRIMARY KEY, attempt_id TEXT NOT NULL REFERENCES capture_attempts(id),
 nonce_payload BLOB NOT NULL, expires_at REAL NOT NULL, consumed_at REAL
);
CREATE TABLE IF NOT EXISTS attendance_decisions(
 lesson_id TEXT NOT NULL REFERENCES lessons(id), student_id TEXT NOT NULL REFERENCES users(id),
 present INTEGER NOT NULL CHECK(present IN(0,1)), reason TEXT NOT NULL,
 actor_id TEXT NOT NULL REFERENCES users(id), recorded_at REAL NOT NULL,
 PRIMARY KEY(lesson_id,student_id)
);
CREATE TABLE IF NOT EXISTS lesson_attendance_snapshots(
 lesson_id TEXT PRIMARY KEY REFERENCES lessons(id)
);
CREATE TABLE IF NOT EXISTS lesson_attendance_roster(
 lesson_id TEXT NOT NULL REFERENCES lesson_attendance_snapshots(lesson_id),
 student_id TEXT NOT NULL REFERENCES users(id), PRIMARY KEY(lesson_id,student_id)
);
CREATE INDEX IF NOT EXISTS lesson_attendance_by_student ON lesson_attendance_roster(student_id,lesson_id);
CREATE TABLE IF NOT EXISTS attendance_review_requests(
 lesson_id TEXT NOT NULL REFERENCES lessons(id), student_id TEXT NOT NULL REFERENCES users(id),
 requested_at REAL NOT NULL, resolved_at REAL, PRIMARY KEY(lesson_id,student_id)
);
CREATE TABLE IF NOT EXISTS password_reset_limits(
 scope_hash TEXT PRIMARY KEY, window_started REAL NOT NULL, request_count INTEGER NOT NULL,
 last_requested REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS password_reset_tokens(
 token_hash TEXT PRIMARY KEY, email_hash TEXT NOT NULL, user_id TEXT REFERENCES users(id),
 browser_id TEXT NOT NULL, code_hash TEXT NOT NULL, generation INTEGER NOT NULL,
 created_at REAL NOT NULL, expires_at REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
 consumed_at REAL
);
CREATE INDEX IF NOT EXISTS password_reset_email ON password_reset_tokens(email_hash,created_at);
"""


class Store:
    def __new__(cls, config):
        if cls is Store and config.database_url:
            from .postgres_store import PostgresStore
            return PostgresStore(config)
        return super().__new__(cls)

    def __init__(self, config: AppConfig):
        self.config = config
        self.backend = "sqlite"
        self.sqlite_version = sqlite3.sqlite_version
        self.schema_version = 5
        self.wal_fixed = wal_runtime_fixed(self.sqlite_version)
        if not self.wal_fixed:
            raise RuntimeError("SQLite WAL-reset fix required: 3.51.3+ or fixed 3.50.7/3.44.6 branch. Upgrade the linked runtime before starting.")
        config.database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.connection() as connection:
            if connection.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() != "wal":
                raise RuntimeError("Unable to enable the required safe WAL journal")
            connection.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
            versions = connection.execute("SELECT version FROM schema_version").fetchall()
            if not versions:
                connection.execute("INSERT INTO schema_version VALUES(5)")
            elif len(versions) == 1 and versions[0][0] == 1:
                self._migrate_v1(connection)
                connection.execute("UPDATE schema_version SET version=5")
            elif len(versions) == 1 and versions[0][0] in {2, 3, 4}:
                connection.execute("UPDATE schema_version SET version=5")
            elif len(versions) != 1 or versions[0][0] != 5:
                connection.rollback()
                raise RuntimeError("Unsupported database schema; preserve it and migrate explicitly")
            connection.commit()
        if os.name != "nt":
            os.chmod(config.database_path, 0o600)

    @staticmethod
    def _migrate_v1(connection):
        # Legacy sessions lasted 300s. Preserve that original deadline as the
        # inferred switching interval, including stored logged-out sessions.
        # Do not invent a new 300s interval merely because the service restarts.
        rows = connection.execute("SELECT s.* FROM sessions s JOIN users u ON u.id=s.user_id JOIN browsers b ON b.id=s.browser_id ORDER BY s.browser_id,s.created_at DESC,(s.revoked_at IS NULL) DESC,s.token_hash DESC")
        seen = set()
        for row in rows:
            if row["browser_id"] in seen or row["expires_at"] <= row["created_at"]:
                continue
            seen.add(row["browser_id"])
            connection.execute("INSERT OR IGNORE INTO browser_cooldowns VALUES(?,?,?,?)",
                               (row["browser_id"], row["user_id"], row["expires_at"] - 300, row["expires_at"]))

    @contextmanager
    def connection(self):
        connection = sqlite3.connect(self.config.database_path, timeout=5, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA synchronous=FULL")
        try:
            yield connection
        finally:
            connection.close()

    @contextmanager
    def transaction(self):
        with self.connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
                connection.commit()
            except BaseException:
                connection.rollback()
                raise

    def close(self):
        return None
