from __future__ import annotations

import argparse
import getpass
import json
import sqlite3
import sys

from .config import AppConfig
from .db import Store
from .security import AppError
from .service import AuthService


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local account, database and backup administration")
    commands = parser.add_subparsers(dest="command", required=True)
    initial = commands.add_parser("bootstrap-admin", help="Create the first administrator and supervised browser invitation")
    initial.add_argument("--email", "--login-name", dest="login_name", required=True,
                         help="Administrator email address (the sign-in identifier)")
    initial.add_argument("--display-name", default="Administrator")
    reset = commands.add_parser("reset-device", help="Trusted local recovery after identity verification")
    reset.add_argument("--login-name", required=True)
    reset.add_argument("--reason", required=True)
    commands.add_parser("initialize", help="Initialize configuration and database schema")
    backup = commands.add_parser("backup", help="Create a new private consistent SQLite snapshot without migrating the source")
    backup.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        config = AppConfig.from_env()
        if args.command == "backup":
            if config.database_url:
                raise ValueError("Use Heroku Postgres backups for the cloud database; this command is SQLite-only")
            from .operations import snapshot_database
            print(json.dumps(snapshot_database(config, args.output), indent=2))
            return 0
        if args.command == "initialize":
            store = Store(config)
            print(json.dumps({"origin": config.origin, "development_http": config.development_http,
                              "database_backend": getattr(store, "backend", "sqlite"),
                              "sqlite_version": store.sqlite_version, "wal_fixed": store.wal_fixed,
                              "schema_version": store.schema_version, "stage": "M2" if config.capture_enabled else "M1",
                              "audio_capture_enabled": config.capture_enabled, "playback_mode": config.playback_mode,
                              "model_configured": config.model_bundle_manifest is not None, "model_backend": config.model_backend,
                              "min_score_raw": config.min_score_raw, "model_loaded": False,
                              "automatic_verification_enabled": False}, indent=2))
            return 0
        service = AuthService(config, revoke_on_start=False)
        if args.command == "bootstrap-admin":
            password = getpass.getpass("New administrator password (12–128 characters): ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                raise ValueError("Passwords did not match")
            value = service.bootstrap_admin(args.login_name, password, args.display_name)
        else:
            value = service.reset_device_local(args.login_name, args.reason)
        if value.get("invitation"):
            print("Deliver this single-use invitation through the supervised local enrollment process. It stays valid until used, replaced or revoked.")
        else:
            print("Browser enrollment cleared. The account remains inactive; reactivate it in the administrator portal, then issue a supervised enrollment invitation.")
        print(json.dumps(value, indent=2))
        return 0
    except (AppError, ValueError, RuntimeError, OSError, sqlite3.Error) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
