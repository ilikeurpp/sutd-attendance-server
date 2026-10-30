"""Public cue localization and a real, fixed-duration recording crop.

No expected code, digit hint or model score enters the locator. A successful
crop establishes marker/sample coverage only, never code or attendance.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import struct
from typing import Any

import numpy as np
import scipy
from scipy import signal


CONTRACT_PATH = Path(__file__).resolve().parents[1] / "signal_contract.json"
_CONTRACT_BYTES = CONTRACT_PATH.read_bytes()
_CONTRACT = json.loads(_CONTRACT_BYTES)
_CONTRACT_SHA256 = hashlib.sha256(_CONTRACT_BYTES).hexdigest()
_SOURCE_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
RATE = 32000
CANONICAL_SAMPLES = 240000
MAX_CAPTURE_SAMPLES = 384000
SUPPORTED_SAMPLE_RATES = (32000, 44100, 48000)


class AudioSignalError(ValueError):
    def __init__(self, code: str, message: str, **details: Any):
        super().__init__(message)
        self.code = code
        self.details = details


def signal_contract() -> dict[str, Any]:
    """Return an independent JSON copy; caller mutation cannot alter gates."""
    return json.loads(_CONTRACT_BYTES)


def contract_sha256() -> str:
    return _CONTRACT_SHA256


def _check_contract() -> None:
    if (_CONTRACT.get("schema") != "attendance-cue-crop-v1"
            or _CONTRACT["sample_rate_hz"] != RATE
            or tuple(_CONTRACT["capture_sample_rates_hz"]) != SUPPORTED_SAMPLE_RATES
            or _CONTRACT["canonical"]["samples"] != CANONICAL_SAMPLES
            or _CONTRACT["max_capture_seconds"] != 12.0
            or _CONTRACT["broadcast_samples"] != 262400
            or _CONTRACT["max_upload_bytes"] != 1152044):
        raise RuntimeError("Unsupported signal contract; release a reviewed new version.")
    cue = _CONTRACT["cue"]
    locator = _CONTRACT["locator"]
    if (cue["start_hz"], cue["end_hz"], cue["duration_seconds"], cue["amplitude"],
            cue["fade_seconds"], _CONTRACT["guard_seconds"]) != (1000.0, 4500.0, .2, .2, .005, .5):
        raise RuntimeError("Public cue differs from the reviewed v1 contract.")
    if (cue["kind"] != "linear_chirp_sine" or cue["phase_radians"] != 0.0
            or cue["fade_kind"] != "half_cosine_in_out_including_endpoints"):
        raise RuntimeError("Unsupported public cue phase/envelope.")
    canonical = _CONTRACT["canonical"]
    if (canonical["seconds"], canonical["preroll_seconds"], canonical["tone_seconds"],
            canonical["gap_seconds"], canonical["postroll_seconds"], canonical["digit_count"],
            canonical["tone_amplitude"], canonical["tone_fade_seconds"]) != (7.5, 1., 1., .5, 1., 4, .12, .01):
        raise RuntimeError("Canonical digit timing differs from the accepted model input.")
    if canonical["frequency_hz_by_digit"] != {str(digit): 1500 + 300 * digit for digit in range(10)}:
        raise RuntimeError("Digit mapping differs from the accepted baseline.")
    if (locator["minimum_abs_correlation"], locator["consistent_segments"],
            locator["minimum_segment_correlation"], locator["distinct_peak_seconds"],
            locator["maximum_raw_candidates"]) != (.25, 4, .15, .05, 64):
        raise RuntimeError("Locator gates differ from the reviewed v1 contract.")
    if any(_CONTRACT[key] is not False for key in
           ("physical_classroom_verified", "physical_presence_verified", "attendance_authority")):
        raise RuntimeError("A signal locator cannot grant attendance authority.")


_check_contract()


def _readonly(value: np.ndarray) -> np.ndarray:
    result = np.array(value, dtype=np.float32, copy=True, order="C")
    result.setflags(write=False)
    return result


def _pcm_hash(value: np.ndarray) -> str:
    return hashlib.sha256(value.astype("<f4", copy=False).tobytes()).hexdigest()


def _validate_pcm(pcm: np.ndarray, *, maximum: int = MAX_CAPTURE_SAMPLES) -> np.ndarray:
    if not isinstance(pcm, np.ndarray) or pcm.dtype != np.float32 or pcm.ndim != 1:
        raise AudioSignalError("invalid_pcm", "Require mono float32 PCM.")
    if not len(pcm) or len(pcm) > maximum:
        raise AudioSignalError("capture_too_long" if len(pcm) > maximum else "invalid_pcm",
                               "PCM duration is outside the bounded contract.")
    if not np.isfinite(pcm).all() or np.max(np.abs(pcm)) > 1.0:
        raise AudioSignalError("invalid_pcm", "Require finite normalized PCM in [-1,1].")
    return pcm


def _fade_envelope(count: int, seconds: float) -> np.ndarray:
    fade = round(seconds * RATE)
    envelope = np.ones(count, dtype=np.float64)
    ramp = .5 - .5 * np.cos(np.linspace(0., np.pi, fade, endpoint=True))
    envelope[:fade] = ramp
    envelope[-fade:] = ramp[::-1]
    return envelope


def generate_public_cue() -> np.ndarray:
    """200ms sine chirp, phase=2pi*(f0*t+0.5*slope*t**2), 5ms fades."""
    cue = _CONTRACT["cue"]
    count = round(cue["duration_seconds"] * RATE)
    time = np.arange(count, dtype=np.float64) / RATE
    slope = (cue["end_hz"] - cue["start_hz"]) / cue["duration_seconds"]
    phase = 2 * np.pi * (cue["start_hz"] * time + .5 * slope * time * time)
    return _readonly(cue["amplitude"] * _fade_envelope(count, cue["fade_seconds"]) * np.sin(phase))


def render_broadcast(code: str) -> np.ndarray:
    """Server-only playback builder. Code never enters localization/inference."""
    if not isinstance(code, str) or len(code) != 4 or any(digit not in "0123456789" for digit in code):
        raise AudioSignalError("invalid_code", "Playback requires four decimal characters.")
    canonical = _CONTRACT["canonical"]
    crop = np.zeros(CANONICAL_SAMPLES, dtype=np.float32)
    count = round(canonical["tone_seconds"] * RATE)
    time = np.arange(count, dtype=np.float64) / RATE
    envelope = _fade_envelope(count, canonical["tone_fade_seconds"])
    for slot, digit in enumerate(code):
        start = round((canonical["preroll_seconds"] + slot *
                       (canonical["tone_seconds"] + canonical["gap_seconds"])) * RATE)
        frequency = canonical["frequency_hz_by_digit"][digit]
        crop[start:start + count] = (canonical["tone_amplitude"] * envelope *
                                    np.sin(2 * np.pi * frequency * time)).astype(np.float32)
    # Playback silence is not capture filler: crop samples come from the microphone.
    packet = np.concatenate((generate_public_cue(),
                             np.zeros(round(_CONTRACT["guard_seconds"] * RATE), dtype=np.float32), crop))
    return _readonly(packet)


def encode_pcm16_wav(pcm: np.ndarray, sample_rate: int = RATE) -> bytes:
    if type(sample_rate) is not int or sample_rate not in SUPPORTED_SAMPLE_RATES:
        raise AudioSignalError("unsupported_sample_rate", "Supported rates:32000,44100,48000.")
    _validate_pcm(pcm, maximum=sample_rate * 12)
    payload = np.rint(np.clip(pcm, -1., 32767 / 32768) * 32768).astype("<i2").tobytes()
    header = struct.pack("<4sI4s4sIHHIIHH4sI", b"RIFF", len(payload) + 36, b"WAVE", b"fmt ",
                         16, 1, 1, sample_rate, sample_rate * 2, 2, 16, b"data", len(payload))
    return header + payload


@dataclass(frozen=True)
class DecodedCapture:
    pcm: np.ndarray
    native_sample_rate: int
    native_sample_count: int
    input_sha256: str
    native_pcm_sha256: str
    pcm_sha256: str
    native_clipped_fraction: float
    resample_up: int
    resample_down: int


def decode_capture_wav(wav_bytes: bytes) -> DecodedCapture:
    """Strict44-byte PCM16 WAV. Resampling never extends observed duration."""
    if not isinstance(wav_bytes, bytes) or len(wav_bytes) < 46:
        raise AudioSignalError("invalid_wav", "Require a nonempty canonical PCM16 WAV.")
    if len(wav_bytes) > _CONTRACT["max_upload_bytes"]:
        raise AudioSignalError("capture_too_long", "Capture exceeds the upload byte bound.")
    fields = struct.unpack("<4sI4s4sIHHIIHH4sI", wav_bytes[:44])
    riff, riff_size, wave, fmt, fmt_size, encoding, channels, rate, byte_rate, alignment, bits, data, data_size = fields
    if (riff, wave, fmt, fmt_size, encoding, channels, alignment, bits, data) != (
            b"RIFF", b"WAVE", b"fmt ", 16, 1, 1, 2, 16, b"data"):
        raise AudioSignalError("invalid_wav", "Require canonical44-byte mono PCM16 header.")
    if rate not in SUPPORTED_SAMPLE_RATES:
        raise AudioSignalError("unsupported_sample_rate", "Supported rates:32000,44100,48000.")
    if (riff_size != len(wav_bytes) - 8 or data_size != len(wav_bytes) - 44
            or data_size % 2 or byte_rate != rate * 2):
        raise AudioSignalError("invalid_wav", "RIFF/PCM lengths or sample layout disagree.")
    count = data_size // 2
    if count > rate * 12:
        raise AudioSignalError("capture_too_long", "Capture exceeds12seconds.")
    integers = np.frombuffer(wav_bytes, dtype="<i2", offset=44)
    native = integers.astype(np.float32) / np.float32(32768)
    divisor = math.gcd(rate, RATE)
    up, down = RATE // divisor, rate // divisor
    if rate == RATE:
        pcm = native.copy()
    else:
        # Filter boundary extension is not packet padding. Discard any ceil output
        # beyond actual recorded duration; a missing crop is always rejected.
        pcm = signal.resample_poly(native, up, down, window=("kaiser", 5.),
                                   padtype="constant").astype(np.float32)
        pcm = pcm[:(count * RATE) // rate]
    if not np.isfinite(pcm).all():
        raise AudioSignalError("invalid_pcm", "Resampler returned nonfinite samples.")
    # Valid PCM16 input can overshoot at resampling edges. Preserve this diagnostic
    # and fail normalized-input validation; never silently normalize/clip it.
    _validate_pcm(pcm)
    return DecodedCapture(_readonly(pcm), rate, count, hashlib.sha256(wav_bytes).hexdigest(),
                          hashlib.sha256(wav_bytes[44:]).hexdigest(), _pcm_hash(pcm),
                          float(np.mean(np.abs(integers.astype(np.int32)) >= 32767)), up, down)


@dataclass(frozen=True)
class LocatedCrop:
    pcm: np.ndarray
    metadata: dict[str, Any]


@dataclass(frozen=True)
class PreparedCapture:
    pcm: np.ndarray
    metadata: dict[str, Any]


def _correlation(left: np.ndarray, right: np.ndarray) -> float:
    left = left.astype(np.float64) - float(np.mean(left, dtype=np.float64))
    right = right.astype(np.float64) - float(np.mean(right, dtype=np.float64))
    denominator = float(np.linalg.norm(left) * np.linalg.norm(right))
    return float(np.dot(left, right) / denominator) if denominator > 1e-15 else 0.


def locate_and_crop(pcm32k: np.ndarray) -> LocatedCrop:
    """Select one public cue, independently of digits, then retain real samples."""
    pcm = _validate_pcm(pcm32k)
    template = generate_public_cue().astype(np.float64)
    template -= template.mean()
    width = len(template)
    if len(pcm) < width:
        raise AudioSignalError("incomplete_packet", "Capture cannot contain a full public cue.")
    values = pcm.astype(np.float64)
    sums = np.concatenate(([0.], np.cumsum(values)))
    squares = np.concatenate(([0.], np.cumsum(values * values)))
    energy = np.maximum(0., squares[width:] - squares[:-width] -
                        (sums[width:] - sums[:-width]) ** 2 / width)
    numerator = signal.fftconvolve(values, template[::-1], mode="valid")
    denominator = np.sqrt(energy) * np.linalg.norm(template)
    correlations = np.divide(numerator, denominator, out=np.zeros_like(numerator), where=denominator > 1e-12)
    scores = np.minimum(1., np.abs(correlations))
    locator = _CONTRACT["locator"]
    threshold = locator["minimum_abs_correlation"]
    separation = round(locator["distinct_peak_seconds"] * RATE)
    peaks, _ = signal.find_peaks(scores, height=threshold, distance=separation)
    candidates = set(peaks.tolist())
    for endpoint in (0, len(scores) - 1):
        if scores[endpoint] >= threshold:
            candidates.add(endpoint)
    # Merge only the frozen local neighborhood, never distant duplicate packets.
    merged: list[int] = []
    for start in sorted(candidates, key=lambda index: (-scores[index], index)):
        if all(abs(start - other) >= separation for other in merged):
            merged.append(start)
    if len(merged) > locator["maximum_raw_candidates"]:
        raise AudioSignalError("cue_ambiguous", "Too many public cue candidates.", candidate_count=len(merged))
    qualified: list[tuple[int, float, list[float]]] = []
    boundaries = np.linspace(0, width, locator["consistent_segments"] + 1, dtype=int)
    for start in merged:
        polarity = 1. if correlations[start] >= 0 else -1.
        segments = [polarity * _correlation(values[start + lo:start + hi], template[lo:hi])
                    for lo, hi in zip(boundaries[:-1], boundaries[1:])]
        if min(segments) >= locator["minimum_segment_correlation"]:
            qualified.append((start, float(scores[start]), segments))
    if not qualified:
        raise AudioSignalError("cue_absent", "No segment-consistent public cue found.",
                               maximum_abs_correlation=float(scores.max()))
    if len(qualified) != 1:
        raise AudioSignalError("cue_ambiguous", "Multiple public cues; no best-window selection.",
                               candidate_count=len(qualified), cue_start_samples=sorted(row[0] for row in qualified))
    cue_start, score, segments = qualified[0]
    crop_start = cue_start + width + round(_CONTRACT["guard_seconds"] * RATE)
    crop_end = crop_start + CANONICAL_SAMPLES
    if crop_end > len(pcm):
        raise AudioSignalError("incomplete_packet", "Recorded samples do not cover the full canonical interval.",
                               available_samples=len(pcm), required_end_sample=crop_end)
    crop = _readonly(pcm[crop_start:crop_end])
    return LocatedCrop(crop, {
        "schema": "attendance-located-crop-v1", "signal_contract_sha256": _CONTRACT_SHA256,
        "signal_source_sha256": _SOURCE_SHA256, "sample_rate_hz": RATE,
        "cue_start_sample": cue_start, "crop_start_sample": crop_start, "crop_end_sample": crop_end,
        "crop_sample_count": len(crop), "input_sample_count": len(pcm),
        "cue_abs_correlation": score, "cue_segment_correlations": segments,
        "qualified_cue_count": 1, "crop_pcm_sha256": _pcm_hash(crop),
        "alignment_succeeded": True, "real_sample_coverage": True,
        "tone_presence_verified": False, "content_verified": False,
        "physical_presence_verified": False, "attendance_authority": False,
    })


def prepare_capture(wav_bytes: bytes) -> PreparedCapture:
    decoded = decode_capture_wav(wav_bytes)
    located = locate_and_crop(decoded.pcm)
    metadata = {
        **located.metadata, "schema": "attendance-prepared-capture-v1",
        "input_wav_sha256": decoded.input_sha256, "native_pcm16_sha256": decoded.native_pcm_sha256,
        "native_sample_rate_hz": decoded.native_sample_rate, "native_sample_count": decoded.native_sample_count,
        "native_duration_seconds": decoded.native_sample_count / decoded.native_sample_rate,
        "native_clipped_fraction": decoded.native_clipped_fraction,
        "resampled_sample_count": len(decoded.pcm), "resampled_pcm_sha256": decoded.pcm_sha256,
        "resample_up": decoded.resample_up, "resample_down": decoded.resample_down,
        "resampler": _CONTRACT["resampler"], "scipy_version": scipy.__version__,
    }
    return PreparedCapture(located.pcm, metadata)
