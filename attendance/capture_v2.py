"""Opt-in whole-record capture. No model is loaded by the cloud process."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets
import sqlite3
import struct
import threading
import uuid
from array import array

from .security import AppError, b64encode, canonical, checked_reason, digest, token, verify_proof

PROTOCOL = "sutd-capture-v2"
CHUNK_BYTES = 262144
RATES = (32000, 44100, 48000)
MAX_SECONDS = 330
GEOFENCE_RADIUS_METERS = 200.0
MIN_MEDOID_STUDENTS = 10
GEOFENCE_FAR_REASON = "Distance more than 200m"
GEOFENCE_DENIED_REASON = "Location permission denied"
ID = re.compile(r"[a-f0-9]{32}")
SHA = re.compile(r"[a-f0-9]{64}")
SCHEMA = """
CREATE TABLE IF NOT EXISTS capture_v2_schema(version INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS capture_v2_rounds(
 round_id TEXT PRIMARY KEY REFERENCES capture_rounds(id), playback_state TEXT NOT NULL,
 playback_version INTEGER NOT NULL, playback_job_id TEXT, finished_at DOUBLE PRECISION,
 model_id TEXT NOT NULL, rule_id TEXT NOT NULL, cutoff DOUBLE PRECISION NOT NULL);
CREATE TABLE IF NOT EXISTS capture_v2_round_devices(
 round_id TEXT PRIMARY KEY, device_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS capture_v2_recordings(
 id TEXT PRIMARY KEY REFERENCES capture_attempts(id), reserved_bytes INTEGER NOT NULL,
 state TEXT NOT NULL, sample_rate INTEGER NOT NULL, max_seconds INTEGER NOT NULL,
 recording_deadline DOUBLE PRECISION NOT NULL, upload_deadline DOUBLE PRECISION NOT NULL,
 session_expires DOUBLE PRECISION NOT NULL, updated_at DOUBLE PRECISION NOT NULL,
 manifest_json TEXT, challenge_id TEXT, challenge_payload BYTEA, challenge_expires DOUBLE PRECISION,
 signature_hash TEXT, pcm_sha256 TEXT, wav_sha256 TEXT, total_bytes INTEGER);
CREATE TABLE IF NOT EXISTS capture_v2_chunks(
 recording_id TEXT NOT NULL REFERENCES capture_v2_recordings(id), chunk_index INTEGER NOT NULL,
 data BYTEA NOT NULL, sha256 TEXT NOT NULL, PRIMARY KEY(recording_id,chunk_index));
CREATE TABLE IF NOT EXISTS cloud_v2_devices(
 id TEXT PRIMARY KEY, session_id TEXT NOT NULL, seen_at DOUBLE PRECISION NOT NULL,
 runtime_ready INTEGER NOT NULL, speaker_ready INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS cloud_v2_jobs(
 id TEXT PRIMARY KEY, kind TEXT NOT NULL, round_id TEXT NOT NULL, recording_id TEXT,
 state TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL, dispatch_by DOUBLE PRECISION NOT NULL,
 deadline DOUBLE PRECISION NOT NULL, lease_until DOUBLE PRECISION, lease_hash TEXT,
 session_id TEXT, payload BYTEA, audio_sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL,
 sample_rate INTEGER NOT NULL, result_json TEXT);
CREATE TABLE IF NOT EXISTS cloud_v2_job_devices(
 job_id TEXT PRIMARY KEY, target_device_id TEXT, leased_device_id TEXT);
CREATE INDEX IF NOT EXISTS cloud_v2_job_queue ON cloud_v2_jobs(state,created_at);
CREATE INDEX IF NOT EXISTS cloud_v2_job_devices_target ON cloud_v2_job_devices(target_device_id);
"""


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def require(condition, code="invalid_v2", message="Invalid whole-record request", status=422):
    if not condition:
        raise AppError(status, code, message)


def haversine_meters(lat1, lon1, lat2, lon2):
    radius_m = 6371000.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlam = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlam / 2.0) ** 2
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))
    return radius_m * c


def parse_location(value):
    if value is None:
        return "omitted", None, None, None
    require(isinstance(value, dict) and set(value) <= {"status", "lat", "lon", "accuracy_m"})
    status = value.get("status")
    require(status in {"granted", "denied", "unavailable"})
    if status != "granted":
        require(value.get("lat") is None and value.get("lon") is None and value.get("accuracy_m") is None)
        return status, None, None, None
    lat, lon, acc = value.get("lat"), value.get("lon"), value.get("accuracy_m")
    require(type(lat) in (int, float) and math.isfinite(lat) and -90.0 <= lat <= 90.0)
    require(type(lon) in (int, float) and math.isfinite(lon) and -180.0 <= lon <= 180.0)
    if acc is not None:
        require(type(acc) in (int, float) and math.isfinite(acc) and 0.0 <= acc <= 100000.0)
        acc = float(acc)
    return "granted", float(lat), float(lon), acc


def header(rate, samples):
    size = samples * 2
    return struct.pack("<4sI4s4sIHHIIHH4sI", b"RIFF", size + 36, b"WAVE", b"fmt ",
                       16, 1, 1, rate, rate * 2, 2, 16, b"data", size)


def broadcast(code):
    """V2 public1s cue +0.5s guard + unchanged7.5s tone protocol, mono32k."""
    rate = 32000
    pcm = array("h", [0]) * (rate * 9)
    def fill(start, seconds, amplitude, frequency=None):
        count, fade = round(seconds * rate), round(.01 * rate)
        for i in range(count):
            t = i / rate
            envelope = .5 - .5 * math.cos(math.pi * min(1., i / fade, (count - 1 - i) / fade))
            phase = 2 * math.pi * (frequency * t if frequency else 1000*t + 1750*t*t)
            pcm[start + i] = round(32767 * amplitude * envelope * math.sin(phase))
    fill(0, 1., .2)
    for slot, digit in enumerate(code):
        fill(round((2.5 + 1.5 * slot) * rate), 1., .12, 1500 + 300 * int(digit))
    import sys
    if sys.byteorder != "little":
        pcm.byteswap()
    return header(rate, len(pcm)) + pcm.tobytes()


class CaptureV2:
    def __init__(self, service):
        self.service, self.config, self.store = service, service.config, service.store
        self.clock = service.now
        self.seal_slots = threading.BoundedSemaphore(4)
        self._cleanup_lock = threading.Lock()
        self._geo_lock = threading.Lock()
        # Ephemeral RAM-only location state: never persisted to DB/disk or exposed to any account.
        self._round_locations = {}
        self._recording_locations = {}
        self._ignored_location_rounds = set()
        self._ignored_recordings = {}
        self._last_cleanup_check = -1e18
        with self.store.transaction() as db:
            for statement in SCHEMA.split(";"):
                if statement.strip():
                    db.execute(statement)
            versions = db.execute("SELECT version FROM capture_v2_schema").fetchall()
            if not versions:
                db.execute("INSERT INTO capture_v2_schema VALUES(1)")
            elif len(versions) != 1 or versions[0][0] != 1:
                raise RuntimeError("Unsupported capture v2 schema; preserve data and migrate explicitly")

    @property
    def configured(self):
        return bool(self.config.capture_v2_enabled and self.config.capture_v2_storage_ready
                    and SHA.fullmatch(self.config.capture_v2_model_id or "")
                    and SHA.fullmatch(self.config.capture_v2_rule_id or ""))

    def guard(self):
        require(self.configured, "capture_v2_unconfigured",
                "Whole recording needs explicit storage and verified model/rule configuration", 503)

    def cleanup(self, db):
        now = self.clock()
        for row in db.execute("SELECT r.id FROM capture_rounds r JOIN capture_v2_rounds v ON v.round_id=r.id WHERE r.state='prepared' AND r.expires_at<=?", (now,)).fetchall():
            self.close_round_in_tx(db, row["id"])
        db.execute("UPDATE capture_rounds SET state='closed' WHERE state='prepared' AND expires_at<=?", (now,))
        expired = db.execute("SELECT j.* FROM cloud_v2_jobs j WHERE j.state IN('queued','leased') AND (j.deadline<=? OR (j.kind='playback' AND j.state='queued' AND (j.dispatch_by<=? OR EXISTS(SELECT 1 FROM capture_rounds r WHERE r.id=j.round_id AND r.state='closed'))))", (now, now)).fetchall()
        for job in expired:
            db.execute("UPDATE cloud_v2_jobs SET state='failed',payload=NULL,result_json=? WHERE id=?", (packed({"status":"error","reason":"job_expired"}), job["id"]))
            if job["kind"] == "playback":
                db.execute("UPDATE capture_v2_rounds SET playback_state='uncertain',playback_version=playback_version+1 WHERE round_id=? AND playback_state!='completed'", (job["round_id"],))
            else:
                self.finish_attempt(db, job["recording_id"], "manual_help", {"status":"error","reason":"processing_deadline"})
        # Re-lease inference after worker loss. Playback is never re-queued.
        db.execute("UPDATE cloud_v2_job_devices SET leased_device_id=NULL WHERE job_id IN (SELECT id FROM cloud_v2_jobs WHERE kind='infer' AND state='leased' AND lease_until<=? AND deadline>?)", (now, now))
        db.execute("UPDATE cloud_v2_jobs SET state='queued',lease_hash=NULL,session_id=NULL WHERE kind='infer' AND state='leased' AND lease_until<=? AND deadline>?", (now, now))
        rows = db.execute("SELECT r.id,r.state,a.completed_at FROM capture_v2_recordings r JOIN capture_attempts a ON a.id=r.id JOIN capture_rounds cr ON cr.id=a.round_id WHERE r.reserved_bytes>0 AND ((r.state IN('recording','uploading','sealing') AND (r.upload_deadline<=? OR cr.state='closed')) OR (a.completed_at IS NOT NULL AND a.completed_at<=?))", (now, now - 3600)).fetchall()
        for row in rows:
            db.execute("DELETE FROM capture_v2_chunks WHERE recording_id=?", (row["id"],))
            db.execute("UPDATE capture_v2_recordings SET reserved_bytes=0,state=? WHERE id=?", ("expired" if row["state"] in {"recording","uploading","sealing"} else row["state"], row["id"]))
            if row["completed_at"] is None:
                self.finish_attempt(db, row["id"], "incomplete", {"status":"incomplete","reason":"upload_expired"})
        db.execute("DELETE FROM cloud_v2_jobs WHERE deadline<?", (now - 3600,))
        db.execute("DELETE FROM cloud_v2_job_devices WHERE job_id NOT IN (SELECT id FROM cloud_v2_jobs)")
        db.execute("DELETE FROM capture_v2_round_devices WHERE round_id NOT IN (SELECT id FROM capture_rounds)")
        self._prune_ephemeral_locations(db, now)

    def _prunable_tracked_rounds(self, db, now):
        with self._geo_lock:
            tracked = sorted(
                set(self._round_locations)
                | set(self._recording_locations)
                | self._ignored_location_rounds
                | set(self._ignored_recordings)
            )
        if not tracked:
            return []
        found = set()
        prunable = []
        for offset in range(0, len(tracked), 500):
            batch = tracked[offset:offset + 500]
            placeholders = ",".join("?" for _ in batch)
            rows = db.execute(
                f"SELECT r.id,r.state,r.created_at,v.playback_state,"
                f"EXISTS(SELECT 1 FROM cloud_v2_jobs j WHERE j.round_id=r.id AND j.state IN('queued','leased')) AS has_job,"
                f"EXISTS(SELECT 1 FROM capture_v2_recordings rec JOIN capture_attempts a ON a.id=rec.id WHERE a.round_id=r.id AND rec.state IN('recording','uploading','sealing','queued','processing')) AS has_rec "
                f"FROM capture_rounds r LEFT JOIN capture_v2_rounds v ON v.round_id=r.id WHERE r.id IN({placeholders})",
                tuple(batch),
            ).fetchall()
            for row in rows:
                found.add(row["id"])
                if row["state"] == "closed" or row["playback_state"] in {"failed", "uncertain"} or (
                    not row["has_job"] and not row["has_rec"] and (row["state"] != "prepared" or row["created_at"] <= now - 7200)
                ):
                    prunable.append(row["id"])
        for rid in tracked:
            if rid not in found:
                prunable.append(rid)
        return prunable

    def _prune_ephemeral_locations(self, db, now):
        for rid in self._prunable_tracked_rounds(db, now):
            self._clear_round_locations(rid)

    def _needs_cleanup(self, db, now=None):
        now = self.clock() if now is None else now
        if self._prunable_tracked_rounds(db, now):
            return True
        return db.execute(
            "SELECT 1 WHERE "
            "EXISTS(SELECT 1 FROM capture_rounds r JOIN capture_v2_rounds v ON v.round_id=r.id WHERE r.state='prepared' AND r.expires_at<=?) "
            "OR EXISTS(SELECT 1 FROM cloud_v2_jobs j WHERE j.state IN('queued','leased') AND (j.deadline<=? OR (j.kind='playback' AND j.state='queued' AND (j.dispatch_by<=? OR EXISTS(SELECT 1 FROM capture_rounds r WHERE r.id=j.round_id AND r.state='closed'))))) "
            "OR EXISTS(SELECT 1 FROM cloud_v2_jobs WHERE kind='infer' AND state='leased' AND lease_until<=? AND deadline>?) "
            "OR EXISTS(SELECT 1 FROM capture_v2_recordings r JOIN capture_attempts a ON a.id=r.id JOIN capture_rounds cr ON cr.id=a.round_id WHERE r.reserved_bytes>0 AND ((r.state IN('recording','uploading','sealing') AND (r.upload_deadline<=? OR cr.state='closed')) OR (a.completed_at IS NOT NULL AND a.completed_at<=?))) "
            "OR EXISTS(SELECT 1 FROM cloud_v2_jobs WHERE deadline<?)",
            (now, now, now, now, now, now, now - 3600, now - 3600),
        ).fetchone() is not None

    def cleanup_if_needed(self):
        now = self.clock()
        with self._cleanup_lock:
            if 0.0 <= now - self._last_cleanup_check < 0.5:
                return
            self._last_cleanup_check = now
        with self.store.connection() as db:
            if not self._needs_cleanup(db, now=now):
                return
        with self.store.transaction() as db:
            self.cleanup(db)

    def _resolve_device_id(self, device_id=None, *, db=None):
        if device_id is None or device_id == "":
            if len(self.config.capture_v2_device_ids) > 1:
                for dev in self.devices_status(db=db):
                    if dev["speaker_available"]:
                        return dev["id"]
            return self.config.capture_v2_device_id
        require(isinstance(device_id, str) and device_id in self.config.capture_v2_device_ids, "invalid_device", "Unknown classroom Pi device", 400)
        return device_id

    def _round_device_id(self, db, round_id):
        meta = db.execute("SELECT device_id FROM capture_v2_round_devices WHERE round_id=?", (round_id,)).fetchone()
        dev = meta["device_id"] if meta and meta["device_id"] else self.config.capture_v2_device_id
        return dev if dev in self.config.capture_v2_device_ids else self.config.capture_v2_device_id

    def devices_status(self, db=None):
        if db is None:
            with self.store.connection() as conn:
                rows = conn.execute("SELECT * FROM cloud_v2_devices").fetchall()
        else:
            rows = db.execute("SELECT * FROM cloud_v2_devices").fetchall()
        by_id = {row["id"]: row for row in rows}
        cutoff = self.clock() - 20
        devices = []
        for dev_id in self.config.capture_v2_device_ids:
            row = by_id.get(dev_id)
            alive = bool(self.configured and row and row["seen_at"] > cutoff and row["runtime_ready"])
            speaker = bool(alive and row["speaker_ready"])
            devices.append({
                "id": dev_id,
                "available": alive,
                "speaker_available": speaker,
                "state": "ready" if speaker else ("speaker_unavailable" if alive else "pi_disconnected_or_unconfigured"),
            })
        return devices

    def availability(self, kind="infer", db=None, device_id=None):
        devices = self.devices_status(db=db)
        if device_id is not None:
            selected = next((d for d in devices if d["id"] == device_id), None)
            alive = bool(selected and selected["available"])
            speaker = bool(selected and selected["speaker_available"])
        else:
            alive = any(d["available"] for d in devices)
            speaker = any(d["speaker_available"] for d in devices)
        ready = alive if kind == "infer" else speaker
        return {"available":ready,"speaker_available":speaker,"state":"ready" if ready else "pi_disconnected_or_unconfigured",
                "model_id":self.config.capture_v2_model_id,"rule_id":self.config.capture_v2_rule_id,
                "physical_playback_confirmed":False,"device_id":device_id or self.config.capture_v2_device_id,
                "device_ids":[d["id"] for d in devices],"devices":devices}

    def info(self):
        return {"enabled":self.config.capture_v2_enabled,"configured":self.configured,"protocol":PROTOCOL,
                "limits":{"wait_seconds":self.config.capture_v2_wait_seconds,"maximum_recording_seconds":330,
                          "tail_seconds":self.config.capture_v2_tail_seconds,"post_finish_upload_seconds":self.config.capture_v2_upload_seconds,
                          "chunk_bytes":CHUNK_BYTES,"sample_rates":list(RATES),"storage_budget_bytes":self.config.capture_v2_storage_bytes,
                          "session_required_at_arm_seconds":600},
                "signal":{"cue_seconds":1,"guard_seconds":.5,"payload_seconds":7.5,"broadcast_seconds":9},
                "runtime":self.availability(),"server_time":self.clock()}

    def round_row(self, db, round_id):
        row = db.execute("SELECT r.*,v.playback_state,v.playback_version,v.playback_job_id,v.finished_at,v.model_id,v.rule_id,v.cutoff,d.device_id AS device_id FROM capture_rounds r JOIN capture_v2_rounds v ON v.round_id=r.id LEFT JOIN capture_v2_round_devices d ON d.round_id=r.id WHERE r.id=?", (round_id,)).fetchone()
        require(row is not None, "not_found", "Whole-record round not found", 404)
        return row

    def _has_lecturer_location(self, round_id):
        with self._geo_lock:
            entry = self._round_locations.get(round_id)
            return bool(entry and entry.get("status") == "granted" and entry.get("lat") is not None and entry.get("lon") is not None)

    def _is_location_ignored(self, round_id):
        with self._geo_lock:
            return round_id in self._ignored_location_rounds

    def public_round(self, row, *, include_location=False):
        value = self.service._round_view(row)
        dev = row["device_id"] if "device_id" in row.keys() and row["device_id"] in self.config.capture_v2_device_ids else self.config.capture_v2_device_id
        value.update(protocol=PROTOCOL,signal=self.info_signal(),device_id=dev,playback={"state":row["playback_state"],"version":row["playback_version"],"finished_at":row["finished_at"]})
        if include_location:
            value["location"] = {
                "lecturer_captured": self._has_lecturer_location(row["id"]),
                "location_ignored": self._is_location_ignored(row["id"]),
                "radius_meters": int(GEOFENCE_RADIUS_METERS),
            }
        return value

    def _save_round_location(self, round_id, parsed_loc, now):
        status, lat, lon, _acc = parsed_loc
        if status == "omitted":
            return
        with self._geo_lock:
            if status == "granted":
                self._ignored_location_rounds.discard(round_id)
            elif round_id in self._ignored_location_rounds:
                return
            existing = self._round_locations.get(round_id)
            if existing and existing.get("status") == "granted" and status != "granted":
                return
            self._round_locations[round_id] = {"status": status, "lat": lat, "lon": lon, "updated_at": now}

    def _save_recording_location(self, recording_id, round_id, user_id, parsed_loc, now):
        status, lat, lon, _acc = parsed_loc
        with self._geo_lock:
            if round_id in self._ignored_location_rounds:
                self._ignored_recordings.setdefault(round_id, set()).add(recording_id)
                return
            if status == "omitted":
                return
            ignored_bucket = self._ignored_recordings.get(round_id)
            if ignored_bucket is not None:
                ignored_bucket.discard(recording_id)
                if not ignored_bucket:
                    self._ignored_recordings.pop(round_id, None)
            bucket = self._recording_locations.setdefault(round_id, {})
            existing = bucket.get(recording_id)
            if existing and existing.get("status") == "granted" and status != "granted":
                return
            bucket[recording_id] = {"user_id": user_id, "status": status, "lat": lat, "lon": lon, "updated_at": now}

    def _pop_recording_location(self, round_id, recording_id):
        with self._geo_lock:
            bucket = self._recording_locations.get(round_id)
            if bucket is not None:
                bucket.pop(recording_id, None)
                if not bucket:
                    self._recording_locations.pop(round_id, None)
            ignored_bucket = self._ignored_recordings.get(round_id)
            if ignored_bucket is not None:
                ignored_bucket.discard(recording_id)
                if not ignored_bucket:
                    self._ignored_recordings.pop(round_id, None)

    def _clear_round_locations(self, round_id):
        with self._geo_lock:
            self._round_locations.pop(round_id, None)
            self._recording_locations.pop(round_id, None)
            self._ignored_location_rounds.discard(round_id)
            self._ignored_recordings.pop(round_id, None)

    def _evaluate_recording_geofence(self, db, round_id, recording_id):
        active_ids = {
            row[0]
            for row in db.execute(
                "SELECT r.id FROM capture_v2_recordings r JOIN capture_attempts a ON a.id=r.id "
                "WHERE a.round_id=? AND r.state NOT IN('cancelled','expired')",
                (round_id,),
            ).fetchall()
        }
        with self._geo_lock:
            if round_id in self._ignored_location_rounds:
                return {"checked": False, "passed": True, "reason": None}
            was_wiped_during_ignore = recording_id in self._ignored_recordings.get(round_id, ())
            bucket = self._recording_locations.get(round_id, {})
            entry = bucket.get(recording_id)
            loc = dict(entry) if entry is not None else None
            located = [
                (item["user_id"], item["lat"], item["lon"])
                for rec_id, item in bucket.items()
                if rec_id in active_ids and item.get("status") == "granted"
                and item.get("lat") is not None and item.get("lon") is not None
            ]
            lec = dict(self._round_locations[round_id]) if round_id in self._round_locations else None
        anchor = self._resolve_anchor_from_snapshot(located, lec)
        if anchor is not None:
            if loc is None and was_wiped_during_ignore:
                return {"checked": False, "passed": True, "reason": None}
            if loc is None or loc.get("status") != "granted" or loc.get("lat") is None or loc.get("lon") is None:
                return {"checked": True, "passed": False, "reason": GEOFENCE_DENIED_REASON}
            dist = haversine_meters(loc["lat"], loc["lon"], anchor["lat"], anchor["lon"])
            if dist > GEOFENCE_RADIUS_METERS:
                return {"checked": True, "passed": False, "reason": GEOFENCE_FAR_REASON}
            return {"checked": True, "passed": True, "reason": None}
        return {"checked": False, "passed": True, "reason": None}

    @staticmethod
    def _resolve_anchor_from_snapshot(located, lec):
        located.sort(key=lambda item: item[0])
        n = len(located)
        if n >= MIN_MEDOID_STUDENTS:
            best_key = None
            best_point = None
            best_count = 0
            for i in range(n):
                uid_i, lat_i, lon_i = located[i]
                cluster_dists = []
                for j in range(n):
                    dist = 0.0 if i == j else haversine_meters(lat_i, lon_i, located[j][1], located[j][2])
                    if dist <= GEOFENCE_RADIUS_METERS:
                        cluster_dists.append(dist)
                count = len(cluster_dists)
                key = (-count, sum(cluster_dists), uid_i)
                if best_key is None or key < best_key:
                    best_key = key
                    best_point = (lat_i, lon_i)
                    best_count = count
            if best_count * 2 > n:
                return {"source": "student_medoid", "lat": best_point[0], "lon": best_point[1]}
        if lec and lec.get("status") == "granted" and lec.get("lat") is not None and lec.get("lon") is not None:
            return {"source": "lecturer", "lat": lec["lat"], "lon": lec["lon"]}
        return None

    @staticmethod
    def info_signal():
        return {"cue_seconds":1,"guard_seconds":.5,"payload_seconds":7.5,"broadcast_seconds":9}

    def teacher(self, db, actor, round_id):
        user = self.service._authorized(db, actor, {"admin","lecturer"})
        row = self.round_row(db, round_id)
        lesson = self.service._lesson(db, row["lesson_id"])
        self.service._class(db, lesson["class_id"], user)
        return row, lesson

    def student(self, db, actor, round_id):
        self.service._student_round(db, actor, round_id, enter=True)
        return self.round_row(db, round_id)

    def owner(self, db, actor, recording_id, *, mutate=False):
        user = self.service._authorized(db, actor)
        row = db.execute("SELECT r.*,a.round_id,a.user_id,a.browser_id,a.generation,a.session_id,a.created_at FROM capture_v2_recordings r JOIN capture_attempts a ON a.id=r.id WHERE r.id=?", (recording_id,)).fetchone()
        require(row is not None, "not_found", "Recording not found", 404)
        if row["user_id"] != user["id"]:
            require(not mutate, "forbidden", "This is another account's recording", 403)
            self.teacher(db, actor, row["round_id"])
        else:
            require(row["browser_id"] == actor.browser_id and row["generation"] == user["generation"], "recording_binding", "Use the originally enrolled recording browser", 403)
            if mutate:
                require(row["session_id"] == actor.session_id, "recording_session", "This recording belongs to the original sign-in session", 409)
        return row, user

    def public_record(self, db, row):
        attempt = self.service._attempt(db, row["id"])
        capture = self.service._capture_view(attempt)
        if isinstance(capture, dict) and isinstance(capture.get("result"), dict):
            capture = dict(capture)
            capture["result"] = {
                "status": capture["result"].get("status"),
                "reason": self.service._safe_capture_reason(attempt),
            }
        return {"id":row["id"],"round_id":attempt["round_id"],"state":row["state"],"created_at":attempt["created_at"],
                "recording_deadline":row["recording_deadline"],"upload_deadline":row["upload_deadline"],"sample_rate":row["sample_rate"],
                "max_seconds":row["max_seconds"],"received_chunks":[{"index":c["chunk_index"],"bytes":c["n"]} for c in db.execute("SELECT chunk_index,length(data) AS n FROM capture_v2_chunks WHERE recording_id=? ORDER BY chunk_index", (row["id"],)).fetchall()],
                "capture":capture}

    def prepare(self, actor, lesson_id, *, location=None, device_id=None):
        self.guard()
        parsed_loc = parse_location(location)
        with self.store.transaction() as db:
            self.cleanup(db);self.service._capture_cleanup(db)
            user=self.service._authorized(db,actor,{"admin","lecturer"});lesson=self.service._lesson(db,lesson_id)
            self.service._class(db,lesson["class_id"],user)
            require(lesson["state"]=="open","lesson_closed","Open a new lesson first",409)
            target_device = self._resolve_device_id(device_id, db=db)
            # Close orphaned V1 rounds left open before V2 was enabled so V2 prepare is never wedged.
            orphan_v1 = db.execute("SELECT r.id FROM capture_rounds r LEFT JOIN capture_v2_rounds v ON v.round_id=r.id WHERE r.lesson_id=? AND r.state!='closed' AND v.round_id IS NULL", (lesson_id,)).fetchall()
            if orphan_v1:
                db.execute("UPDATE capture_rounds SET state='closed' WHERE lesson_id=? AND state!='closed' AND id NOT IN(SELECT round_id FROM capture_v2_rounds)", (lesson_id,))
                self.service._capture_cleanup(db)
            require(not db.execute("SELECT 1 FROM capture_rounds WHERE lesson_id=? AND state!='closed'",(lesson_id,)).fetchone(),"round_already_open","Close the preceding round first",409)
            if db.execute("SELECT COUNT(*) FROM capture_rounds").fetchone()[0]>=10000:
                raise AppError(503,"capture_capacity","Round history capacity reached")
            code=None
            for _ in range(32):
                candidate=f"{secrets.randbelow(10000):04d}"
                if not db.execute("SELECT 1 FROM capture_rounds WHERE lesson_id=? AND private_code=?",(lesson_id,candidate)).fetchone():code=candidate;break
            require(code is not None,"capture_capacity","Fresh lesson code unavailable",503)
            rid=uuid.uuid4().hex;now=self.clock()
            db.execute("INSERT INTO capture_rounds(id,lesson_id,private_code,state,created_at,expires_at,playback_mode,created_by) VALUES(?,?,?,'prepared',?,?,'pi_alsa',?)",(rid,lesson_id,code,now,now+self.config.capture_v2_wait_seconds,user["id"]))
            db.execute("INSERT INTO capture_v2_rounds VALUES(?,'unclaimed',0,NULL,NULL,?,?,?)", (rid,self.config.capture_v2_model_id,self.config.capture_v2_rule_id,self.config.capture_v2_min_score_raw))
            db.execute("INSERT INTO capture_v2_round_devices(round_id,device_id) VALUES(?,?) ON CONFLICT(round_id) DO UPDATE SET device_id=excluded.device_id", (rid, target_device))
            self._save_round_location(rid, parsed_loc, now)
            self.service._audit(db,user["id"],"prepare_v2_round",rid,"Fresh bounded whole-record round prepared")
            return {"round":self.public_round(self.round_row(db,rid), include_location=True),"server_time":self.clock()}

    def current(self, actor, lesson_id, teacher=False):
        self.cleanup_if_needed()
        with self.store.connection() as db:
            user = self.service._authorized(db, actor, {"admin", "lecturer"} if teacher else {"student"})
            lesson = self.service._lesson(db, lesson_id)
            if teacher:
                self.service._class(db, lesson["class_id"], user)
            else:
                require(db.execute("SELECT 1 FROM enrolments WHERE class_id=? AND student_id=?", (lesson["class_id"], user["id"])).fetchone(), "not_enrolled", "Account is not in this class", 403)
            row = db.execute("SELECT r.id FROM capture_rounds r JOIN capture_v2_rounds v ON v.round_id=r.id WHERE r.lesson_id=? ORDER BY r.created_at DESC,r.id DESC LIMIT 1", (lesson_id,)).fetchone()
            rt = self.availability(db=db)
            feats = {"audio_capture_enabled": self.service._capture_active(), "automatic_verification_enabled": self.service._capture_active() and rt["available"]}
            result = {"lesson": self.service._lesson_view(lesson, features=feats), "next_lesson": None, "round": None, "runtime": rt, "server_time": self.clock()}
            if lesson["state"] == "closed":
                candidates = db.execute("SELECT l.*,c.name AS class_name FROM lessons l JOIN classes c ON c.id=l.class_id WHERE l.class_id=? AND l.state='open' AND l.id!=? ORDER BY l.created_at DESC,l.id DESC LIMIT 2", (lesson["class_id"], lesson_id)).fetchall()
                if len(candidates) == 1:
                    result["next_lesson"] = self.service._lesson_view(candidates[0], features=feats)
            if row:
                rid = row[0]
                result["round"] = self.public_round(self.round_row(db, rid), include_location=teacher)
                if not teacher:
                    ready = db.execute("SELECT * FROM capture_readiness WHERE round_id=? AND user_id=?", (rid, user["id"])).fetchone()
                    result["readiness"] = self.service._ready_view(ready, actor)
                    rec = db.execute("SELECT r.* FROM capture_v2_recordings r JOIN capture_attempts a ON a.id=r.id WHERE a.round_id=? AND a.user_id=?", (rid, user["id"])).fetchone()
                    result["recording"] = self.public_record(db, rec) if rec else None
            if not teacher:
                result.setdefault("recording", None)
                result.setdefault("readiness", {"ready": False, "eligible": False})
            return result

    def reserve(self, actor, round_id, value):
        self.guard(); rid=value.get("recording_id"); rate=value.get("sample_rate")
        require(isinstance(rid,str) and ID.fullmatch(rid) and type(rate) is int and rate in RATES and value.get("max_seconds")==330)
        parsed_loc = parse_location(value.get("location"))
        with self.store.transaction() as db:
            self.cleanup(db); row=self.student(db,actor,round_id);self.service._open_round(row,self.service._lesson(db,row["lesson_id"]))
            now=self.clock()
            require(row["state"]=="prepared" and row["expires_at"]>now,"round_not_prepared","Prepare a fresh round first",409)
            require(actor.expires_at-now>=600,"session_too_short","Renew this account before a long recording",409)
            existing=db.execute("SELECT r.*,a.browser_id,a.generation,a.received_at FROM capture_v2_recordings r JOIN capture_attempts a ON a.id=r.id WHERE a.round_id=? AND a.user_id=?",(round_id,actor.user["id"])).fetchone()
            size=44+rate*330*2
            if existing:
                require(existing["browser_id"]==actor.browser_id and existing["generation"]==actor.user["generation"],"recording_binding","Use the originally enrolled recording browser",403)
                ready_row=db.execute("SELECT ready_until FROM capture_readiness WHERE round_id=? AND user_id=?",(round_id,actor.user["id"])).fetchone()
                rearmable=(existing["received_at"] is None and (existing["state"] in {"cancelled","expired"} or (existing["state"]=="recording" and existing["id"]!=rid and (not ready_row or ready_row["ready_until"]<=now))))
                if rearmable:
                    db.execute("DELETE FROM capture_result_proofs WHERE attempt_id=?",(existing["id"],))
                    db.execute("DELETE FROM capture_v2_chunks WHERE recording_id=?",(existing["id"],))
                    db.execute("DELETE FROM capture_v2_recordings WHERE id=?",(existing["id"],))
                    db.execute("DELETE FROM capture_attempts WHERE id=?",(existing["id"],))
                    db.execute("UPDATE capture_readiness SET observed_frames=0,ready_until=0,eligible=0,updated_at=? WHERE round_id=? AND user_id=?",(now,round_id,actor.user["id"]))
                    self._pop_recording_location(round_id, existing["id"])
                else:
                    owned,_=self.owner(db,actor,existing["id"],mutate=True)
                    require(existing["id"]==rid and existing["sample_rate"]==rate,"capture_conflict","One recording is reserved per account and round",409)
                    if existing["state"] == "recording":
                        self._save_recording_location(existing["id"], round_id, actor.user["id"], parsed_loc, now)
                    return {"recording":self.public_record(db,owned),"server_time":now}
            used=db.execute("SELECT COALESCE(SUM(reserved_bytes),0) FROM capture_v2_recordings WHERE reserved_bytes>0").fetchone()[0]
            used+=db.execute("SELECT COALESCE(SUM(length(wav_bytes)),0) FROM capture_attempts WHERE wav_bytes IS NOT NULL").fetchone()[0]
            require(used+size<=self.config.capture_v2_storage_bytes,"capture_storage_full","Whole-record storage budget cannot admit this recording",503)
            pending=db.execute("SELECT COUNT(*) FROM capture_v2_recordings WHERE state IN('recording','uploading','sealing','queued','processing')").fetchone()[0]
            require(pending<100,"capture_capacity","The complete-record cohort limit is reached",503)
            deadline=now+330; upload=min(deadline+self.config.capture_v2_upload_seconds,actor.expires_at)
            try:
                db.execute("INSERT INTO capture_attempts(id,round_id,user_id,browser_id,generation,session_id,status,created_at) VALUES(?,?,?,?,?,?,'reserved',?)",(rid,round_id,actor.user["id"],actor.browser_id,actor.user["generation"],actor.session_id,now))
                db.execute("INSERT INTO capture_v2_recordings(id,reserved_bytes,state,sample_rate,max_seconds,recording_deadline,upload_deadline,session_expires,updated_at) VALUES(?,?,'recording',?,330,?,?,?,?)",(rid,size,rate,deadline,upload,actor.expires_at,now))
            except sqlite3.IntegrityError as exc:
                raise AppError(409,"capture_conflict","One recording is reserved per account and round") from exc
            self._save_recording_location(rid, round_id, actor.user["id"], parsed_loc, now)
            rec=db.execute("SELECT * FROM capture_v2_recordings WHERE id=?",(rid,)).fetchone()
            return {"recording":self.public_record(db,rec),"server_time":now}

    def ready(self,actor,round_id,value):
        self.guard()
        with self.store.transaction() as db:
            row=self.student(db,actor,round_id); rec,_=self.owner(db,actor,value.get("recording_id"),mutate=True)
            now=self.clock()
            if row["state"]=="prepared":require(row["expires_at"]>now,"round_not_prepared","Prepare a fresh round first",409)
            require(rec["round_id"]==round_id and rec["state"]=="recording" and now<rec["recording_deadline"],"recording_expired","Start a fresh recording round",409)
            active=value.get("active");frames=value.get("observed_frames");rate=value.get("sample_rate")
            require(type(active) is bool)
            if active:require(type(frames) is int and 256<=frames<=rec["sample_rate"]*330 and rate==rec["sample_rate"])
            old=db.execute("SELECT * FROM capture_readiness WHERE round_id=? AND user_id=?",(round_id,actor.user["id"])).fetchone()
            if row["state"]=="started":require(old and old["eligible"],"not_ready","Only the pre-admitted cohort may record",409)
            require(row["state"]!="closed","round_closed","Round was cancelled",409)
            until=now+15 if active else 0
            if active and row["state"]=="prepared" and (not old or old["observed_frames"]==0):
                elapsed=frames/rec["sample_rate"]
                started_at=now if elapsed<=0.5 else max(rec["created_at"],now-elapsed)
                db.execute("UPDATE capture_attempts SET created_at=? WHERE id=?",(started_at,rec["id"]))
            if old:
                if active and old["observed_frames"]>0:require(frames>old["observed_frames"],"microphone_stalled","Microphone samples must progress",409)
                db.execute("UPDATE capture_readiness SET browser_id=?,generation=?,sample_rate=?,observed_frames=?,ready_until=?,updated_at=? WHERE round_id=? AND user_id=?",(actor.browser_id,actor.user["generation"],rec["sample_rate"],frames if active else 0,until,now,round_id,actor.user["id"]))
            else:db.execute("INSERT INTO capture_readiness VALUES(?,?,?,?,?,?,?,0,?)",(round_id,actor.user["id"],actor.browser_id,actor.user["generation"],rec["sample_rate"],frames if active else 0,until,now))
            ready=db.execute("SELECT * FROM capture_readiness WHERE round_id=? AND user_id=?",(round_id,actor.user["id"])).fetchone()
            return {"round":self.public_round(row),"readiness":self.service._ready_view(ready,actor),"server_time":now}

    def readiness(self, actor, round_id):
        value = self.service.readiness(actor, round_id)
        self.cleanup_if_needed()
        with self.store.connection() as db:
            row, _ = self.teacher(db, actor, round_id)
            value["round"] = self.public_round(row, include_location=True)
            rec_rows = db.execute("SELECT r.*,a.user_id,a.created_at FROM capture_v2_recordings r JOIN capture_attempts a ON a.id=r.id WHERE a.round_id=?", (round_id,)).fetchall()
            chunk_rows = db.execute("SELECT c.recording_id,c.chunk_index,length(c.data) AS n FROM capture_v2_chunks c JOIN capture_attempts a ON a.id=c.recording_id WHERE a.round_id=? ORDER BY c.recording_id,c.chunk_index", (round_id,)).fetchall()
            chunks_by_rec = {}
            for c in chunk_rows:
                chunks_by_rec.setdefault(c["recording_id"], []).append({"index": c["chunk_index"], "bytes": c["n"]})
            rec_by_user = {r["user_id"]: r for r in rec_rows}
            for student in value["students"]:
                rec = rec_by_user.get(student["id"])
                capture = student.get("capture")
                if capture:
                    capture = dict(capture)
                    result = capture.get("result")
                    if isinstance(result, dict):
                        metadata = result.get("metadata") if isinstance(result.get("metadata"), dict) else {}
                        rule = result.get("backend_decision_rule") if isinstance(result.get("backend_decision_rule"), dict) else {}
                        geo_reason = rule.get("geofence_reason") if rule.get("geofence_reason") in {GEOFENCE_FAR_REASON, GEOFENCE_DENIED_REASON} else None
                        capture["result"] = {"status": result.get("status"), "reason": result.get("reason") or metadata.get("reason"), "geofence_reason": geo_reason, "min_score_raw": result.get("min_score_raw")}
                    student["capture"] = capture
                if rec:
                    student["recording"] = {
                        "id": rec["id"], "round_id": round_id, "state": rec["state"],
                        "created_at": rec["created_at"], "recording_deadline": rec["recording_deadline"],
                        "upload_deadline": rec["upload_deadline"], "sample_rate": rec["sample_rate"],
                        "max_seconds": rec["max_seconds"],
                        "received_chunks": chunks_by_rec.get(rec["id"], []),
                        "capture": capture,
                    }
                else:
                    student["recording"] = None
            return value

    def _start_prepared(self,db,row,lesson):
        # Caller owns the writer transaction. Admission and playback enqueue can
        # therefore commit together without a second browser request or lock.
        now=self.clock()
        require(row["state"]=="prepared" and row["expires_at"]>now,"round_not_prepared","Use a fresh prepared round",409)
        target_device = self._round_device_id(db, row["id"])
        device=db.execute("SELECT * FROM cloud_v2_devices WHERE id=?",(target_device,)).fetchone()
        require(device and device["seen_at"]>now-20 and device["runtime_ready"] and device["speaker_ready"],"pi_unavailable","Verified Pi and speaker adapter must be ready",503)
        eligible=db.execute("SELECT a.user_id FROM capture_attempts a JOIN capture_v2_recordings r ON r.id=a.id JOIN capture_readiness q ON q.round_id=a.round_id AND q.user_id=a.user_id JOIN users u ON u.id=a.user_id JOIN enrolments e ON e.student_id=u.id WHERE a.round_id=? AND r.state='recording' AND r.recording_deadline>? AND q.ready_until>? AND q.generation=u.generation AND u.active=1 AND e.class_id=?",(row["id"],now,now,lesson["class_id"])).fetchall()
        require(eligible,"not_ready","No fresh, storage-reserved microphone is ready",409)
        for member in eligible:db.execute("UPDATE capture_readiness SET eligible=1 WHERE round_id=? AND user_id=?",(row["id"],member[0]))
        db.execute("UPDATE capture_rounds SET state='started',started_at=?,upload_deadline=? WHERE id=?",(now,now+330+self.config.capture_v2_upload_seconds,row["id"]))
        return len(eligible)

    def start(self,actor,round_id):
        self.guard()
        with self.store.transaction() as db:
            row,lesson=self.teacher(db,actor,round_id); self.service._open_round(row,lesson)
            eligible_count=self._start_prepared(db,row,lesson)
            return {"round":self.public_round(self.round_row(db,round_id), include_location=True),"eligible_count":eligible_count,"server_time":self.clock()}

    def set_round_location(self, actor, round_id, location):
        self.guard()
        parsed_loc = parse_location(location)
        require(parsed_loc[0] != "omitted")
        with self.store.transaction() as db:
            self.cleanup(db)
            row, lesson = self.teacher(db, actor, round_id)
            self.service._open_round(row, lesson)
            require(row["state"] != "closed" and row["playback_state"] == "unclaimed", "round_not_prepared", "Share location before playback starts", 409)
            now = self.clock()
            self._save_round_location(round_id, parsed_loc, now)
            return {"round": self.public_round(row, include_location=True), "server_time": now}

    def ignore_round_location(self, actor, round_id):
        self.guard()
        with self.store.transaction() as db:
            self.cleanup(db)
            row, lesson = self.teacher(db, actor, round_id)
            self.service._open_round(row, lesson)
            require(row["state"] != "closed" and row["playback_state"] == "unclaimed", "round_not_prepared", "Ignore location before playback starts", 409)
            prior_db_ids = {r[0] for r in db.execute("SELECT id FROM capture_attempts WHERE round_id=?", (round_id,)).fetchall()}
            with self._geo_lock:
                self._round_locations.pop(round_id, None)
                prior_ram_ids = set(self._recording_locations.pop(round_id, None) or ())
                self._ignored_location_rounds.add(round_id)
                merged_ids = prior_db_ids | prior_ram_ids
                if merged_ids:
                    self._ignored_recordings[round_id] = merged_ids
                else:
                    self._ignored_recordings.pop(round_id, None)
            return {"round": self.public_round(row, include_location=True), "server_time": self.clock()}

    def set_round_device(self, actor, round_id, device_id):
        self.guard()
        with self.store.transaction() as db:
            target_device = self._resolve_device_id(device_id, db=db)
            row, lesson = self.teacher(db, actor, round_id)
            self.service._open_round(row, lesson)
            require(row["state"] in {"prepared", "started"} and row["playback_state"] == "unclaimed", "playback_already_claimed", "Cannot change classroom Pi after playback starts", 409)
            db.execute("INSERT INTO capture_v2_round_devices(round_id,device_id) VALUES(?,?) ON CONFLICT(round_id) DO UPDATE SET device_id=excluded.device_id", (round_id, target_device))
            return {"round": self.public_round(self.round_row(db, round_id), include_location=True), "server_time": self.clock()}

    def play(self,actor,round_id,*,location=None,device_id=None):
        self.guard()
        parsed_loc = parse_location(location)
        with self.store.transaction() as db:
            row,lesson=self.teacher(db,actor,round_id);self.service._open_round(row,lesson)
            if device_id is not None:
                target_device = self._resolve_device_id(device_id, db=db)
                if target_device != self._round_device_id(db, round_id):
                    require(row["playback_state"] == "unclaimed", "playback_already_claimed", "Cannot change classroom Pi after playback starts", 409)
                    db.execute("INSERT INTO capture_v2_round_devices(round_id,device_id) VALUES(?,?) ON CONFLICT(round_id) DO UPDATE SET device_id=excluded.device_id", (round_id, target_device))
                    row = self.round_row(db, round_id)
            else:
                target_device = self._round_device_id(db, round_id)
            if row["state"]=="prepared":
                self._start_prepared(db,row,lesson)
                row=self.round_row(db,round_id)
            else:
                require(row["state"]=="started" and row["playback_state"]=="unclaimed","playback_already_claimed","This broadcast cannot be replayed",409)
                now_chk = self.clock()
                dev_chk = db.execute("SELECT * FROM cloud_v2_devices WHERE id=?", (target_device,)).fetchone()
                require(dev_chk and dev_chk["seen_at"] > now_chk - 20 and dev_chk["runtime_ready"] and dev_chk["speaker_ready"], "pi_unavailable", "Verified Pi and speaker adapter must be ready", 503)
            require(row["state"]=="started" and row["playback_state"]=="unclaimed","playback_already_claimed","This broadcast cannot be replayed",409)
            # A one-use broadcast must fit before every admitted microphone's
            # hard stop, including dispatch/playback ACK budget and the real tail.
            # Check before rendering or claiming: a rejected late play is inert.
            now=self.clock()
            cohort=db.execute("SELECT r.recording_deadline,r.state FROM capture_v2_recordings r JOIN capture_attempts a ON a.id=r.id JOIN capture_readiness q ON q.round_id=a.round_id AND q.user_id=a.user_id WHERE a.round_id=? AND q.eligible=1 AND r.state!='cancelled'",(round_id,)).fetchall()
            require(cohort and all(rec["state"]=="recording" and rec["recording_deadline"]>now+22+self.config.capture_v2_tail_seconds for rec in cohort),"recording_window_too_short","The admitted recording window cannot contain this broadcast; close the round and prepare a new one",409)
            audio=broadcast(row["private_code"]);jid=uuid.uuid4().hex;now=self.clock()
            require(all(rec["recording_deadline"]>now+22+self.config.capture_v2_tail_seconds for rec in cohort),"recording_window_too_short","The admitted recording window ended while preparing playback; close the round and prepare a new one",409)
            self._save_round_location(round_id, parsed_loc, now)
            db.execute("INSERT INTO cloud_v2_jobs(id,kind,round_id,state,created_at,dispatch_by,deadline,payload,audio_sha256,size_bytes,sample_rate) VALUES(?,'playback',?,'queued',?,?,?,?,?,?,32000)",(jid,round_id,now,now+5,now+22,audio,digest(audio),len(audio)))
            db.execute("INSERT INTO cloud_v2_job_devices(job_id,target_device_id,leased_device_id) VALUES(?,?,NULL) ON CONFLICT(job_id) DO UPDATE SET target_device_id=excluded.target_device_id", (jid, target_device))
            db.execute("UPDATE capture_rounds SET playback_claimed_at=? WHERE id=?",(now,round_id))
            db.execute("UPDATE capture_v2_rounds SET playback_state='queued',playback_version=playback_version+1,playback_job_id=? WHERE round_id=?",(jid,round_id))
            return {"round":self.public_round(self.round_row(db,round_id), include_location=True),"server_time":now}

    def close_round_in_tx(self, db, round_id):
        jobs = db.execute("SELECT * FROM cloud_v2_jobs WHERE round_id=? AND state IN('queued','leased')", (round_id,)).fetchall()
        for job in jobs:
            if job["kind"] == "infer":
                self.finish_attempt(db, job["recording_id"], "manual_help", {"status": "error", "reason": "round_cancelled"})
        db.execute("UPDATE cloud_v2_jobs SET state='failed',payload=NULL,result_json=? WHERE round_id=? AND state IN('queued','leased')", (packed({"status": "error", "reason": "round_cancelled"}), round_id))
        db.execute("DELETE FROM capture_v2_chunks WHERE recording_id IN (SELECT id FROM capture_attempts WHERE round_id=?)", (round_id,))
        unsealed = db.execute("SELECT r.id FROM capture_v2_recordings r JOIN capture_attempts a ON a.id=r.id WHERE a.round_id=? AND r.state IN('recording','uploading','sealing')", (round_id,)).fetchall()
        for record in unsealed:
            db.execute("UPDATE capture_v2_recordings SET state='cancelled',reserved_bytes=0,updated_at=? WHERE id=?", (self.clock(), record["id"]))
            self.finish_attempt(db, record["id"], "manual_help", {"status": "error", "reason": "round_cancelled"})
        db.execute("UPDATE capture_v2_recordings SET reserved_bytes=0,updated_at=? WHERE id IN (SELECT id FROM capture_attempts WHERE round_id=?) AND state NOT IN ('recording','uploading','sealing') AND reserved_bytes>0", (self.clock(), round_id))
        db.execute("UPDATE capture_v2_rounds SET playback_state=CASE WHEN playback_state='completed' THEN playback_state ELSE 'failed' END,playback_version=CASE WHEN playback_state IN ('completed','failed') THEN playback_version ELSE playback_version+1 END WHERE round_id=?", (round_id,))
        self._clear_round_locations(round_id)

    def close(self, actor, round_id, reason):
        reason = checked_reason(reason)
        with self.store.transaction() as db:
            row, _ = self.teacher(db, actor, round_id)
            # Cancellation, job fencing and visible results commit together.
            # Do not leave a window for an ACK to verify a cancelled round.
            if row["state"] != "closed":
                self.service._audit(db, actor.user["id"], "close_capture_round", round_id, reason)
                db.execute("UPDATE capture_rounds SET state='closed' WHERE id=?", (round_id,))
            self.close_round_in_tx(db, round_id)
            self.service._capture_cleanup(db)
            return {"round": self.public_round(self.round_row(db, round_id), include_location=True), "server_time": self.clock()}

    def get_recording(self, actor, rid):
        self.cleanup_if_needed()
        with self.store.connection() as db:
            row, _ = self.owner(db, actor, rid)
            return {"recording": self.public_record(db, row), "server_time": self.clock()}

    def upload_guard(self,db,actor,rid):
        self.guard()
        rec,user=self.owner(db,actor,rid,mutate=True);round_row=self.round_row(db,rec["round_id"])
        self.service._open_round(round_row,self.service._lesson(db,round_row["lesson_id"]))
        ready=db.execute("SELECT eligible FROM capture_readiness WHERE round_id=? AND user_id=?",(rec["round_id"],user["id"])).fetchone()
        require(ready and ready[0] and round_row["playback_state"]=="completed","playback_not_finished","Wait for authoritative playback completion",409)
        require(self.clock()<rec["upload_deadline"] and self.clock()<rec["session_expires"],"upload_expired","The recording upload deadline ended",409)
        return rec,user,round_row

    def chunk(self,actor,rid,index,audio,sha):
        require(type(index) is int and 0<=index<121 and isinstance(audio,bytes) and 0<len(audio)<=CHUNK_BYTES and len(audio)%2==0 and isinstance(sha,str) and SHA.fullmatch(sha) and hmac.compare_digest(digest(audio),sha))
        with self.store.transaction() as db:
            rec,_,_=self.upload_guard(db,actor,rid)
            old=db.execute("SELECT sha256,length(data) AS n FROM capture_v2_chunks WHERE recording_id=? AND chunk_index=?",(rid,index)).fetchone()
            if old:
                require(old[0]==sha and old[1]==len(audio),"chunk_conflict","A stored chunk cannot be replaced",409)
                return {"index":index,"bytes":len(audio),"idempotent":True}
            require(rec["state"] in {"recording","uploading"},"recording_sealed","Recording is immutable",409)
            total=db.execute("SELECT COALESCE(SUM(length(data)),0) FROM capture_v2_chunks WHERE recording_id=?",(rid,)).fetchone()[0]
            require(total+len(audio)<=rec["sample_rate"]*330*2,"recording_too_large","Advertised recording bound exceeded",413)
            db.execute("INSERT INTO capture_v2_chunks VALUES(?,?,?,?)",(rid,index,audio,sha))
            db.execute("UPDATE capture_v2_recordings SET state='uploading',updated_at=? WHERE id=?",(self.clock(),rid))
            return {"index":index,"bytes":len(audio),"idempotent":False}

    def challenge(self,actor,rid,manifest):
        require(isinstance(manifest,dict) and set(manifest)=={"sample_rate","sample_count","pcm_sha256","chunk_size_bytes","chunk_count","chunk_sha256"})
        count=manifest["sample_count"]; hashes=manifest["chunk_sha256"]
        require(type(count) is int and count>0 and manifest["chunk_size_bytes"]==CHUNK_BYTES and isinstance(hashes,list) and 1<=len(hashes)<=121 and type(manifest["chunk_count"]) is int and manifest["chunk_count"]==len(hashes) and all(isinstance(s,str) and SHA.fullmatch(s) for s in hashes) and isinstance(manifest["pcm_sha256"],str) and SHA.fullmatch(manifest["pcm_sha256"]))
        with self.store.transaction() as db:
            rec,user,round_row=self.upload_guard(db,actor,rid)
            require(rec["state"] in {"recording", "uploading", "sealing"}, "recording_sealed", "Recording is immutable", 409)
            require(manifest["sample_rate"]==rec["sample_rate"] and count<=rec["sample_rate"]*330 and (count*2+CHUNK_BYTES-1)//CHUNK_BYTES==len(hashes))
            chunks=db.execute("SELECT chunk_index,sha256,length(data) AS n FROM capture_v2_chunks WHERE recording_id=? ORDER BY chunk_index",(rid,)).fetchall()
            require(len(chunks)==len(hashes) and all(c[0]==i and c[1]==hashes[i] and c[2]==min(CHUNK_BYTES,count*2-i*CHUNK_BYTES) for i,c in enumerate(chunks)),"chunks_incomplete","All exact ordered chunks must arrive before sealing",409)
            encoded=packed(manifest)
            if rec["manifest_json"]:
                require(rec["manifest_json"]==encoded,"manifest_conflict","The final manifest is immutable",409)
                if rec["challenge_expires"]>self.clock():
                    return {"challenge_id":rec["challenge_id"],"payload_b64":b64encode(bytes(rec["challenge_payload"])),"expires_at":rec["challenge_expires"],"server_time":self.clock()}
            cid=uuid.uuid4().hex; expiry=min(self.clock()+60,rec["upload_deadline"],rec["session_expires"])
            payload=canonical({"protocol":PROTOCOL,"action":"seal_recording","nonce":token(),"origin":self.config.origin,"recording_id":rid,"round_id":rec["round_id"],"lesson_id":round_row["lesson_id"],"user_id":user["id"],"browser_id":actor.browser_id,"credential_generation":user["generation"],"public_key_fingerprint":user["key_fingerprint"],"session_id":actor.session_id,"manifest":manifest,"model_id":round_row["model_id"],"rule_id":round_row["rule_id"],"raw_score_cutoff":round_row["cutoff"],"expires_at":expiry})
            db.execute("UPDATE capture_v2_recordings SET state='sealing',manifest_json=?,challenge_id=?,challenge_payload=?,challenge_expires=? WHERE id=?",(encoded,cid,payload,expiry,rid))
            return {"challenge_id":cid,"payload_b64":b64encode(payload),"expires_at":expiry,"server_time":self.clock()}

    def receipt(self,db,rec,duplicate):
        attempt=self.service._attempt(db,rec["id"])
        return {"recording":self.public_record(db,rec),"receipt_token":attempt["receipt_token"],"receipt_expires_at":attempt["receipt_expires_at"],"idempotent":duplicate,"server_time":self.clock()}

    def seal(self,actor,rid,value):
        if not self.seal_slots.acquire(False):raise AppError(503,"seal_busy","Record verification is busy; retry the same sealed manifest")
        try:
            with self.store.transaction() as db:
                rec,user=self.owner(db,actor,rid,mutate=True)
                require(value.get("challenge_id")==rec["challenge_id"] and isinstance(value.get("signature"),str))
                signature_hash=digest(value["signature"])
                if rec["signature_hash"]:
                    require(rec["signature_hash"]==signature_hash,"seal_conflict","Only the identical final signature may be retried",409)
                    return self.receipt(db,rec,True)
                rec,user,_=self.upload_guard(db,actor,rid)
                require(rec["state"]=="sealing" and rec["challenge_expires"]>self.clock() and verify_proof(json.loads(user["key_jwk"]),bytes(rec["challenge_payload"]),value["signature"]),"invalid_capture_proof","The immutable recording signature is invalid or expired",401)
                manifest=json.loads(rec["manifest_json"])
            pcm_hash=hashlib.sha256();wav_hash=hashlib.sha256(header(rec["sample_rate"],manifest["sample_count"]))
            with self.store.connection() as db:
                for chunk in db.execute("SELECT data FROM capture_v2_chunks WHERE recording_id=? ORDER BY chunk_index",(rid,)):
                    block=bytes(chunk[0]);pcm_hash.update(block);wav_hash.update(block)
                if not hmac.compare_digest(pcm_hash.hexdigest(),manifest["pcm_sha256"]):
                    state_row=db.execute("SELECT r.state AS rec_state,rnd.state AS round_state FROM capture_v2_recordings r JOIN capture_attempts a ON a.id=r.id JOIN capture_rounds rnd ON rnd.id=a.round_id WHERE r.id=?",(rid,)).fetchone()
                    if state_row and state_row["round_state"]=="closed":
                        raise AppError(409,"round_closed","This capture round is closed; contact the lecturer")
                    if state_row and state_row["rec_state"] in {"cancelled","expired"}:
                        raise AppError(409,"seal_conflict","This recording was cancelled or expired")
                    raise AppError(409,"recording_hash_mismatch","Whole recording digest differs from signed manifest")
            with self.store.transaction() as db:
                rec,_,round_row=self.upload_guard(db,actor,rid)
                if rec["signature_hash"]:
                    require(rec["signature_hash"]==signature_hash,"seal_conflict","Different final proof",409);return self.receipt(db,rec,True)
                require(rec["state"] == "sealing" and rec["challenge_id"] == value.get("challenge_id") and rec["challenge_expires"] > self.clock(), "seal_expired", "Final proof expired", 409)
                now=self.clock();receipt=token();size=44+manifest["sample_count"]*2; job=uuid.uuid4().hex
                db.execute("UPDATE capture_v2_recordings SET state='queued',reserved_bytes=?,signature_hash=?,pcm_sha256=?,wav_sha256=?,total_bytes=?,updated_at=? WHERE id=?",(size,signature_hash,pcm_hash.hexdigest(),wav_hash.hexdigest(),size,now,rid))
                db.execute("UPDATE capture_attempts SET status='queued',sample_rate=?,sample_count=?,pcm_sha256=?,wav_hash=?,signature_hash=?,challenge_id=?,nonce_payload=?,proof_expires_at=?,received_at=?,receipt_token=?,receipt_expires_at=? WHERE id=?",(rec["sample_rate"],manifest["sample_count"],pcm_hash.hexdigest(),wav_hash.hexdigest(),signature_hash,rec["challenge_id"],rec["challenge_payload"],rec["challenge_expires"],now,receipt,now+900,rid))
                target_device = self._round_device_id(db, rec["round_id"])
                db.execute("INSERT INTO cloud_v2_jobs(id,kind,round_id,recording_id,state,created_at,dispatch_by,deadline,audio_sha256,size_bytes,sample_rate) VALUES(?,'infer',?,?,'queued',?,?,?,?,?,?)",(job,rec["round_id"],rid,now,now+900,now+900,wav_hash.hexdigest(),size,rec["sample_rate"]))
                db.execute("INSERT INTO cloud_v2_job_devices(job_id,target_device_id,leased_device_id) VALUES(?,?,NULL) ON CONFLICT(job_id) DO UPDATE SET target_device_id=excluded.target_device_id", (job, target_device))
                return self.receipt(db,db.execute("SELECT * FROM capture_v2_recordings WHERE id=?",(rid,)).fetchone(),False)
        finally:self.seal_slots.release()

    def cancel(self,actor,rid,reason):
        self.guard()
        reason=checked_reason(reason)
        with self.store.transaction() as db:
            rec,_=self.owner(db,actor,rid,mutate=True)
            round_row=self.round_row(db,rec["round_id"])
            if round_row["state"]=="closed" or rec["state"] in {"cancelled","expired"}:
                return {"recording":self.public_record(db,rec),"server_time":self.clock()}
            require(rec["state"] in {"recording","uploading","sealing"},"already_received","Accepted recordings cannot be replaced",409)
            db.execute("DELETE FROM capture_v2_chunks WHERE recording_id=?",(rid,));db.execute("UPDATE capture_v2_recordings SET state='cancelled',reserved_bytes=0,updated_at=? WHERE id=?",(self.clock(),rid))
            db.execute("UPDATE capture_readiness SET ready_until=0,observed_frames=0 WHERE round_id=? AND user_id=?",(rec["round_id"],rec["user_id"]))
            self.finish_attempt(db,rid,"manual_help",{"status":"error","reason":"student_cancelled"})
            self._pop_recording_location(rec["round_id"], rid)
            if round_row["state"] != "prepared":
                has_pending_rec = db.execute("SELECT 1 FROM capture_v2_recordings r JOIN capture_attempts a ON a.id=r.id WHERE a.round_id=? AND r.state IN('recording','uploading','sealing','queued','processing') LIMIT 1", (rec["round_id"],)).fetchone()
                has_pending_job = db.execute("SELECT 1 FROM cloud_v2_jobs WHERE round_id=? AND state IN('queued','leased') LIMIT 1", (rec["round_id"],)).fetchone()
                if not has_pending_rec and not has_pending_job:
                    self._clear_round_locations(rec["round_id"])
            return {"recording":self.public_record(db,db.execute("SELECT * FROM capture_v2_recordings WHERE id=?",(rid,)).fetchone()),"server_time":self.clock()}

    def finish_attempt(self,db,rid,status,result):
        db.execute("UPDATE capture_attempts SET status=?,result_json=?,completed_at=? WHERE id=?",(status,packed(result),self.clock(),rid))
        db.execute("UPDATE capture_v2_recordings SET state='complete',reserved_bytes=0,updated_at=? WHERE id=? AND state NOT IN('cancelled','expired')",(self.clock(),rid))
        db.execute("DELETE FROM capture_v2_chunks WHERE recording_id=?",(rid,))

    def identity(self,value):
        require(isinstance(value,dict) and isinstance(value.get("device_id"),str) and value["device_id"] in self.config.capture_v2_device_ids and isinstance(value.get("session_id"),str) and ID.fullmatch(value["session_id"]),"pi_identity","Wrong classroom worker identity",403)

    def register(self,value):
        self.identity(value); runtime=value.get("runtime")
        require(isinstance(runtime,dict) and type(runtime.get("available")) is bool and type(value.get("speaker_ready")) is bool)
        valid=bool(self.configured and runtime["available"] and runtime.get("model_id")==self.config.capture_v2_model_id and runtime.get("rule_id")==self.config.capture_v2_rule_id)
        with self.store.transaction() as db:
            self.cleanup(db);old=db.execute("SELECT * FROM cloud_v2_devices WHERE id=?",(value["device_id"],)).fetchone()
            require(not old or old["session_id"]==value["session_id"] or old["seen_at"]<=self.clock()-20,"pi_already_connected","Stop the other worker and wait20seconds",409)
            db.execute("INSERT INTO cloud_v2_devices VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET session_id=excluded.session_id,seen_at=excluded.seen_at,runtime_ready=excluded.runtime_ready,speaker_ready=excluded.speaker_ready",(value["device_id"],value["session_id"],self.clock(),int(valid),int(value["speaker_ready"])))
        return {"registered":True,"model_binding_valid":valid,"server_time":self.clock()}

    def next_job(self,value):
        self.register(value)
        dev_id = value["device_id"]
        with self.store.transaction() as db:
            device=db.execute("SELECT * FROM cloud_v2_devices WHERE id=?",(dev_id,)).fetchone()
            if not device["runtime_ready"]:return {"job":None,"server_time":self.clock()}
            now=self.clock()
            job=db.execute("SELECT j.* FROM cloud_v2_jobs j LEFT JOIN cloud_v2_job_devices jd ON jd.job_id=j.id WHERE j.state='queued' AND j.deadline>? AND (j.kind='infer' OR (?=1 AND j.dispatch_by>? AND (jd.target_device_id IS NULL OR jd.target_device_id=?))) ORDER BY CASE WHEN j.kind='playback' THEN 0 ELSE 1 END,CASE WHEN jd.target_device_id=? THEN 0 ELSE 1 END,j.created_at,j.id LIMIT 1",(now,device["speaker_ready"],now,dev_id,dev_id)).fetchone()
            if not job:return {"job":None,"server_time":self.clock()}
            lease=token();until=min(job["deadline"],self.clock()+90)
            db.execute("UPDATE cloud_v2_jobs SET state='leased',lease_hash=?,lease_until=?,session_id=? WHERE id=?",(digest(lease),until,value["session_id"],job["id"]))
            db.execute("INSERT INTO cloud_v2_job_devices(job_id,target_device_id,leased_device_id) VALUES(?,NULL,?) ON CONFLICT(job_id) DO UPDATE SET leased_device_id=excluded.leased_device_id",(job["id"],dev_id))
            if job["kind"]=="playback":db.execute("UPDATE capture_v2_rounds SET playback_state='playing',playback_version=playback_version+1 WHERE round_id=?",(job["round_id"],))
            else:
                db.execute("UPDATE capture_v2_recordings SET state='processing' WHERE id=?",(job["recording_id"],));db.execute("UPDATE capture_attempts SET status='processing' WHERE id=?",(job["recording_id"],))
            return {"job":{"job_id":job["id"],"kind":job["kind"],"lease":lease,"deadline":job["deadline"],"lease_until":until,"dispatch_by":job["dispatch_by"],"server_time":self.clock(),"audio":{"size_bytes":job["size_bytes"],"sha256":job["audio_sha256"],"sample_rate":job["sample_rate"],"download_path":"/bridge/v2/jobs/"+job["id"]+"/audio","chunk_bytes":CHUNK_BYTES}},"server_time":self.clock()}

    def leased_device_id(self, job_id, session_id, lease):
        if not (isinstance(job_id, str) and ID.fullmatch(job_id) and isinstance(session_id, str) and ID.fullmatch(session_id) and isinstance(lease, str) and 1 <= len(lease) <= 128):
            return None
        with self.store.connection() as db:
            job = db.execute("SELECT j.session_id,j.lease_hash,jd.target_device_id,jd.leased_device_id FROM cloud_v2_jobs j LEFT JOIN cloud_v2_job_devices jd ON jd.job_id=j.id WHERE j.id=?", (job_id,)).fetchone()
            if not job or job["session_id"] != session_id or not job["lease_hash"] or not hmac.compare_digest(job["lease_hash"], digest(lease)):
                return None
            return job["leased_device_id"] or job["target_device_id"] or self.config.capture_v2_device_id

    def leased(self,db,job_id,session_id,lease,*,completed=False):
        require(isinstance(job_id,str) and ID.fullmatch(job_id) and isinstance(session_id,str) and ID.fullmatch(session_id) and isinstance(lease,str) and 1<=len(lease)<=128,"pi_lease","Invalid worker lease identity",403)
        job=db.execute("SELECT * FROM cloud_v2_jobs WHERE id=?",(job_id,)).fetchone()
        require(job and isinstance(lease,str) and job["session_id"]==session_id and job["lease_hash"] and hmac.compare_digest(job["lease_hash"],digest(lease)),"pi_lease","Job is not leased to this worker",403)
        require((completed and job["state"]=="completed") or (job["state"]=="leased" and job["deadline"]>self.clock() and job["lease_until"]>self.clock()),"pi_expired","Job lease expired",409)
        if job["state"]!="completed":
            jd = db.execute("SELECT target_device_id,leased_device_id FROM cloud_v2_job_devices WHERE job_id=?", (job["id"],)).fetchone()
            lease_dev = (jd["leased_device_id"] or jd["target_device_id"]) if jd and (jd["leased_device_id"] or jd["target_device_id"]) else self.config.capture_v2_device_id
            device=db.execute("SELECT * FROM cloud_v2_devices WHERE id=?",(lease_dev,)).fetchone()
            require(device and device["session_id"]==session_id and device["seen_at"]>self.clock()-20,"pi_session","Worker session is no longer current",409)
        return job

    def heartbeat(self,job_id,value):
        self.identity(value)
        with self.store.transaction() as db:
            job=self.leased(db,job_id,value["session_id"],value.get("lease"));until=min(job["deadline"],self.clock()+90)
            db.execute("UPDATE cloud_v2_jobs SET lease_until=? WHERE id=?",(until,job_id));return {"lease_until":until,"deadline":job["deadline"]}

    def audio(self,job_id,session_id,lease,offset,length):
        require(type(offset) is int and offset>=0 and type(length) is int and 1<=length<=CHUNK_BYTES)
        with self.store.connection() as db:
            job=self.leased(db,job_id,session_id,lease)
            require(offset+length<=job["size_bytes"],"audio_range","Requested bytes exceed audio",416)
            if job["kind"]=="playback":return bytes(job["payload"])[offset:offset+length]
            rec=db.execute("SELECT * FROM capture_v2_recordings WHERE id=?",(job["recording_id"],)).fetchone();manifest=json.loads(rec["manifest_json"])
            prefix=header(rec["sample_rate"],manifest["sample_count"]);end=offset+length;out=bytearray()
            if offset<44:out.extend(prefix[offset:min(44,end)])
            start=max(44,offset)-44;stop=max(44,end)-44
            if stop>start:
                low=start//CHUNK_BYTES;high=(stop-1)//CHUNK_BYTES
                for chunk in db.execute("SELECT chunk_index,data FROM capture_v2_chunks WHERE recording_id=? AND chunk_index>=? AND chunk_index<=? ORDER BY chunk_index",(rec["id"],low,high)):
                    base=chunk[0]*CHUNK_BYTES;raw=bytes(chunk[1]);out.extend(raw[max(0,start-base):min(len(raw),stop-base)])
            require(len(out)==length,"audio_missing","Stored whole-record bytes are incomplete",409);return bytes(out)

    def complete(self,value):
        self.guard()
        self.identity(value);result=value.get("result");encoded=packed(result)
        require(isinstance(result,dict) and len(encoded.encode())<=16384)
        result=json.loads(encoded)  # Never mutate the acknowledged wire object.
        def bounded(x,depth=0):
            require(depth<=6)
            if isinstance(x,dict):
                require(len(x)<=32 and not set(x)&{"logits","probabilities","pcm","wav","private_code","expected_code"})
                for v in x.values():bounded(v,depth+1)
            elif isinstance(x,list):
                require(len(x)<=16 and not any(isinstance(v,list) for v in x))
                for v in x:bounded(v,depth+1)
            elif isinstance(x,str):require(len(x)<=256)
            else:require(x is None or type(x) in (bool,int,float))
        bounded(result)
        with self.store.transaction() as db:
            job=self.leased(db,value.get("job_id"),value["session_id"],value.get("lease"),completed=True)
            require(value.get("audio_sha256")==job["audio_sha256"],"pi_audio_binding","Wrong immutable audio binding",403)
            if job["state"]=="completed":
                require(job["result_json"]==encoded,"pi_result_changed","Completed result cannot change",409);return {"received":True,"duplicate":True}
            round_row=self.round_row(db,job["round_id"])
            if job["kind"]=="playback":
                require(result.get("status") in {"completed","error"} and result.get("physical_playback_confirmed") is False)
                state="completed" if result["status"]=="completed" and round_row["state"]!="closed" else "failed"
                now=self.clock();db.execute("UPDATE capture_v2_rounds SET playback_state=?,playback_version=playback_version+1,finished_at=? WHERE round_id=?",(state,now,job["round_id"]))
                if state=="completed":
                    deadline=now+self.config.capture_v2_upload_seconds
                    db.execute("UPDATE capture_rounds SET upload_deadline=? WHERE id=?",(deadline,job["round_id"]))
                    db.execute("UPDATE capture_v2_recordings SET upload_deadline=CASE WHEN session_expires<? THEN session_expires ELSE ? END WHERE id IN(SELECT id FROM capture_attempts WHERE round_id=?)",(deadline,deadline,job["round_id"]))
            else:
                require(result.get("model_id")==round_row["model_id"] and result.get("rule_id")==round_row["rule_id"] and result.get("status") in {"decoded","unknown","incomplete","ambiguous","error"} and isinstance(result.get("metadata"),dict) and result["metadata"].get("expected_code_received") is False,"pi_model_binding","Wrong temporal model/rule/result schema",422)
                status="incomplete" if result["status"] in {"incomplete","ambiguous"} else "manual_help"
                attempt=self.service._attempt(db,job["recording_id"]);user=self.service._user(db,attempt["user_id"])
                geo=self._evaluate_recording_geofence(db,round_row["id"],attempt["id"])
                if result["status"]=="decoded":
                    score=result.get("min_score_raw");prediction=result.get("predicted_code")
                    partial=result.get("metadata",{}).get("partial_code")
                    require(type(score) in (int,float) and math.isfinite(score) and 0<=score<=1 and isinstance(prediction,str) and re.fullmatch(r"[0-9]{4}",prediction),"pi_decoding","Invalid blind temporal decoding",422)
                    require(partial is None or (isinstance(partial,str) and re.fullmatch(r"[0-9?]{4}",partial) and partial.count("?")<=1),"pi_decoding","Invalid blind temporal decoding",422)
                    within_window=True
                    if round_row["finished_at"] is not None and attempt["created_at"] is not None and attempt["sample_rate"] and attempt["sample_count"]:
                        recorded_seconds=attempt["sample_count"]/attempt["sample_rate"]
                        max_allowed_seconds=max(0.0,round_row["finished_at"]-attempt["created_at"])+self.config.capture_v2_tail_seconds+20.0
                        if recorded_seconds>max_allowed_seconds:
                            within_window=False
                    code_matched=(prediction==round_row["private_code"]) or (isinstance(partial,str) and len(partial)==4 and partial.count("?")<=1 and all(p==e for p,e in zip(partial,round_row["private_code"]) if p!="?"))
                    status="verified" if within_window and user["active"] and user["generation"]==attempt["generation"] and code_matched and score>=round_row["cutoff"] and geo["passed"] else "not_verified"
                    if not geo["passed"] and not result.get("reason"):
                        result["reason"]=geo["reason"]
                    result["backend_decision_rule"]={
                        "raw_score_cutoff":round_row["cutoff"],
                        "exact_code_required":bool(prediction==round_row["private_code"]),
                        "calibrated_probability":False,
                        "within_playback_window":within_window,
                        "geofence_checked":geo["checked"],
                        "geofence_passed":geo["passed"],
                        "geofence_radius_meters":int(GEOFENCE_RADIUS_METERS),
                        "geofence_reason":geo["reason"],
                    }
                else:
                    if not geo["passed"] and not result.get("reason"):
                        result["reason"]=geo["reason"]
                    result["backend_decision_rule"]={
                        "raw_score_cutoff":round_row["cutoff"],
                        "exact_code_required":True,
                        "calibrated_probability":False,
                        "geofence_checked":geo["checked"],
                        "geofence_passed":geo["passed"],
                        "geofence_radius_meters":int(GEOFENCE_RADIUS_METERS),
                        "geofence_reason":geo["reason"],
                    }
                self.finish_attempt(db,job["recording_id"],status,result)
            db.execute("UPDATE cloud_v2_jobs SET state='completed',payload=NULL,result_json=? WHERE id=?",(encoded,job["id"]))
            if job["kind"]=="playback":
                if state=="failed":
                    self._clear_round_locations(round_row["id"])
            else:
                has_pending_rec = db.execute("SELECT 1 FROM capture_v2_recordings r JOIN capture_attempts a ON a.id=r.id WHERE a.round_id=? AND r.state IN('recording','uploading','sealing','queued','processing') LIMIT 1", (round_row["id"],)).fetchone()
                has_pending_job = db.execute("SELECT 1 FROM cloud_v2_jobs WHERE round_id=? AND state IN('queued','leased') LIMIT 1", (round_row["id"],)).fetchone()
                if not has_pending_rec and not has_pending_job:
                    self._clear_round_locations(round_row["id"])
            return {"received":True,"duplicate":False}
