"""Private, non-overwriting SQLite snapshot; no app startup or schema migration."""
from pathlib import Path
from contextlib import closing
import hashlib
import os
import sqlite3
import time

from .db import wal_runtime_fixed


def snapshot_database(config, output):
    source = config.database_path
    output = Path(output).expanduser().resolve()
    if output == source or output.is_relative_to(config.web_dir) or not output.parent.is_dir():
        raise ValueError("Choose a new snapshot file in an existing private directory outside web assets")
    if not source.is_file() or not wal_runtime_fixed(sqlite3.sqlite_version):
        raise ValueError("A real source database and fixed linked SQLite are required")
    started = time.monotonic()
    def progress(status, remaining, total):
        if time.monotonic() - started > 30:
            raise RuntimeError("Snapshot exceeded 30 seconds; preserve and inspect the incomplete destination")
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=5)) as original:
        descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)
        with closing(sqlite3.connect(output, timeout=5)) as snapshot:
            original.backup(snapshot, pages=256, progress=progress, sleep=.05)
            if snapshot.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise RuntimeError("Snapshot integrity check failed; do not use this destination")
            schema = snapshot.execute("SELECT version FROM schema_version").fetchone()[0]
    return {"snapshot": str(output), "bytes": output.stat().st_size,
            "sha256": hashlib.sha256(output.read_bytes()).hexdigest(), "schema_version": schema,
            "quick_check": "ok", "source_migrated": False}
