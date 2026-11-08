"""Session-bound, spreadsheet-safe attendance downloads."""
from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import io
import math
import re


SINGAPORE = timezone(timedelta(hours=8))
COLUMNS = (
    "class_name", "session_name", "session_date", "session_time",
    "attendance_date", "attendance_time", "timezone", "student_id",
    "login_name", "display_name", "attendance", "basis", "manual_reason",
    "capture_status",
)


def _local_parts(value):
    if value is None or isinstance(value, bool):
        return "", ""
    try:
        stamp = float(value)
        if not math.isfinite(stamp):
            return "", ""
        local = datetime.fromtimestamp(stamp, SINGAPORE)
        return local.strftime("%Y-%m-%d"), local.strftime("%H:%M:%S")
    except (ValueError, TypeError, OverflowError, OSError):
        return "", ""


def _cell(value):
    text = "" if value is None else str(value)
    if text == "--":
        return text
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def attendance_csv(report):
    """Return UTF-8 BOM CSV; unchecked students have no attendance timestamp."""
    lesson = report["lesson"]
    session_date, session_time = _local_parts(lesson.get("created_at"))
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(COLUMNS)
    for student in report["students"]:
        attendance_date, attendance_time = _local_parts(student.get("decision_at"))
        values = (
            lesson.get("class_name"), lesson.get("title"), session_date,
            session_time, attendance_date, attendance_time, "Asia/Singapore (UTC+08:00)",
            student.get("student_id"), student.get("login_name"),
            student.get("display_name"), student.get("attendance"),
            student.get("basis"), student.get("manual_reason"),
            student.get("latest_capture_status"),
        )
        writer.writerow([_cell(value) for value in values])
    return stream.getvalue().encode("utf-8-sig")


def attendance_filename(lesson):
    date, clock = _local_parts(lesson.get("created_at"))
    class_slug = re.sub(r"[^a-zA-Z0-9]+", "-", str(lesson.get("class_name") or lesson.get("title") or "")).strip("-").lower()[:32]
    identity = re.sub(r"[^a-zA-Z0-9_-]", "", str(lesson.get("id", "")))[:16] or "session"
    stamp = date.replace("-", "") + "-" + clock.replace(":", "") if date else "session"
    prefix = f"attendance-{class_slug}" if class_slug else "attendance"
    return f"{prefix}-{stamp}-{identity}.csv"
