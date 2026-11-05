"""Explicit local ALSA playback. An exit status cannot attest speaker audibility."""
from __future__ import annotations

import shutil
import subprocess
import sys
import threading

from .security import AppError


class AlsaHubPlayer:
    def __init__(self, device="default"):
        self.device = device
        self.executable = shutil.which("aplay") if sys.platform == "linux" else None
        self._lock = threading.Lock()

    def availability(self):
        return {"available": self.executable is not None, "mode": "pi_alsa",
                "physical_playback_confirmed": False}

    def play(self, wav_bytes):
        if not self.executable:
            raise AppError(503, "playback_unavailable", "The Pi ALSA player is unavailable")
        if not self._lock.acquire(blocking=False):
            raise AppError(503, "speaker_busy", "The hub speaker is busy; close this round and prepare another")
        try:
            # No shell, file, replay loop, volume changes or XRUN recovery.
            result = subprocess.run([self.executable, "-q", "-N", "--fatal-errors", "-t", "wav",
                                     "-D", self.device], input=wav_bytes, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=15, check=False)
            if result.returncode != 0:
                raise AppError(503, "playback_failed", "Hub playback failed; this broadcast is not replayed")
            return {"status": "completed", "mode": "pi_alsa", "physical_playback_confirmed": False}
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise AppError(503, "playback_failed", "Hub playback failed or timed out; prepare a new round") from exc
        finally:
            self._lock.release()
