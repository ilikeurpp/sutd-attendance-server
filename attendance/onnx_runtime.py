"""Resident ONNX CPU digit receiver with a contained, runtime-only bundle."""
from __future__ import annotations

import hashlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path, PurePosixPath
import platform
import re
import sys
import threading
from typing import Any

MODEL_SHA = "8acdd9f9e2a402ed4d73d0e24b55b150611be9b6f437624d0bd87e0b1107277e"
RULE_SHA = "12527269ee56ad77e3bd91f7d4f0c1720000d9358e2e5528c7886f0a75fe1cee"
MAX_WAV_BYTES = 1152044
_SHA = re.compile(r"[0-9a-f]{64}")
_MEMBERS = {
    "graph": "receiver.onnx", "frontend_constants": "frontend.npz",
    "frontend_source": "portable_frontend.py", "verifier_source": "verify.py",
    "signal_source": "attendance/audio_signal.py", "signal_contract": "signal_contract.json",
    "adapter_source": "onnx_runtime.py", "runtime_policy": "runtime_policy.json",
    "license": "EfficientAT_LICENSE",
}
_ARTIFACT_HASHES = {
    "graph": "48f048d2bd5c7645ef3f30881a6927bf6f294d42aabdfb422f780869e6b4c83c",
    "frontend_constants": "aac26a8449145ed5d300f2bb1246cbbc4563fe7801cc0a6dffcfe5d6c3d90491",
    "frontend_source": "02a31c67e3550179a40e4a614834182eb014b17126a78c881d3a4693f2fa5ac3",
    "verifier_source": "34e7b7d99c6fa6d6ba5ff76560b71b877f9ae782a145642ea81b26247302b4fb",
    "signal_source": "bbf306d53c84de2e09aa16cd4b5aaffab2bbfcf15f1aafe2225d95bdcbdbea44",
    "signal_contract": "82ed825c6151317f14a4c5dca5ddaba0ba9c155618f2b1cb0ae731719e26d67b",
}
_PACKAGES = {"numpy": "2.3.5", "scipy": "1.16.2", "onnxruntime": "1.23.2"}


def _hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _member(root: Path, relative: str) -> Path:
    if (not isinstance(relative, str) or not relative or "\\" in relative or ":" in relative
            or PurePosixPath(relative).is_absolute()
            or any(part in ("", ".", "..") for part in relative.split("/"))):
        raise ValueError("Only contained relative bundle paths are allowed")
    result = (root / relative).resolve()
    if not result.is_relative_to(root) or not result.is_file():
        raise ValueError("Missing or escaped bundle member")
    return result


def _module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError("Cannot load verified runtime module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(name, None)
        raise
    return module


class OnnxDigitRuntime:
    def __init__(self, bundle_manifest: str | Path, expected_manifest_sha256: str, *, threads: int = 3):
        self._lock = threading.RLock()
        self._state, self._reason = "unavailable", "not_started"
        self._session = self._front = self._audio = self._verify = None
        self._manifest_sha = expected_manifest_sha256
        self._policy_sha = None
        try:
            if (not isinstance(expected_manifest_sha256, str) or not _SHA.fullmatch(expected_manifest_sha256)
                    or type(threads) is not int or threads != 3):
                raise ValueError("Require an independent manifest SHA and three CPU threads")
            path = Path(bundle_manifest).resolve()
            if _hash(path) != expected_manifest_sha256:
                raise ValueError("Independent manifest SHA mismatch")
            bundle = json.loads(path.read_text(encoding="utf-8"))
            if (bundle.get("schema") != "attendance-digit-runtime-v2"
                    or bundle.get("model_sha256") != MODEL_SHA
                    or bundle.get("operating_rule_sha256") != RULE_SHA
                    or bundle.get("cpu_threads") != threads
                    or bundle.get("input_shape") != [1, 1, 128, 750]
                    or bundle.get("output_shape") != [1, 4, 11]
                    or bundle.get("runtime_packages") != _PACKAGES
                    or set(bundle.get("files", {})) != set(_MEMBERS)):
                raise ValueError("Unsupported model/runtime contract")
            files = {}
            for key, relative in _MEMBERS.items():
                record = bundle["files"][key]
                if record.get("path") != relative:
                    raise ValueError("Unexpected runtime member path")
                member = _member(path.parent, relative)
                if (not isinstance(record.get("sha256"), str) or not _SHA.fullmatch(record["sha256"])
                        or type(record.get("bytes")) is not int or member.stat().st_size != record["bytes"]
                        or _hash(member) != record["sha256"]
                        or (key in _ARTIFACT_HASHES and record["sha256"] != _ARTIFACT_HASHES[key])):
                    raise ValueError("Runtime member hash/size mismatch: " + key)
                files[key] = member
            if _hash(Path(__file__).resolve()) != bundle["files"]["adapter_source"]["sha256"]:
                raise ValueError("Executing adapter differs from its pinned runtime source")
            policy = json.loads(files["runtime_policy"].read_text(encoding="utf-8"))
            expected_policy = {
                "schema": "attendance-digit-policy-v1", "minimum_score_raw_default": .5,
                "sample_rate_hz": 32000, "canonical_samples": 240000, "digit_count": 4, "unknown_label": 10,
                "mel_shape": [1, 1, 128, 750], "logit_shape": [1, 4, 11],
                "inference_input": "WAV_only_no_expected_code",
                "decision_owner": "backend_exact_code_and_signed_admission_cutoff",
            }
            if policy != expected_policy:
                raise ValueError("Fixed runtime input/policy mismatch")
            self._policy_sha = bundle["files"]["runtime_policy"]["sha256"]
            if platform.python_version_tuple()[:2] not in (("3", "11"), ("3", "12"), ("3", "13")):
                raise ValueError("Require a supported CPython3.11/3.12/3.13 runtime")
            for package, expected in _PACKAGES.items():
                if importlib.metadata.version(package) != expected:
                    raise ValueError("Runtime package version mismatch: " + package)
            import numpy as np
            import onnxruntime as ort
            self._np = np
            suffix = expected_manifest_sha256[:16]
            self._audio = _module(files["signal_source"], "_attendance_signal_v2_" + suffix)
            self._verify = _module(files["verifier_source"], "_attendance_decode_v2_" + suffix)
            frontend = _module(files["frontend_source"], "_attendance_frontend_v2_" + suffix)
            if (self._audio.CONTRACT_PATH.resolve() != files["signal_contract"]
                    or self._audio.contract_sha256() != _ARTIFACT_HASHES["signal_contract"]):
                raise ValueError("Signal module loaded a different contract")
            self._front = frontend.OfficialFrontend(files["frontend_constants"],
                                                    expected_sha256=_ARTIFACT_HASHES["frontend_constants"])
            options = ort.SessionOptions()
            options.intra_op_num_threads = threads
            options.inter_op_num_threads = 1
            options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
            options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            options.log_severity_level = 3
            self._session = ort.InferenceSession(str(files["graph"]), options, providers=["CPUExecutionProvider"])
            inputs, outputs = self._session.get_inputs(), self._session.get_outputs()
            if (self._session.get_providers() != ["CPUExecutionProvider"] or len(inputs) != 1 or len(outputs) != 1
                    or inputs[0].name != "mel" or inputs[0].type != "tensor(float)"
                    or inputs[0].shape != [1, 1, 128, 750] or outputs[0].name != "logits"
                    or outputs[0].type != "tensor(float)" or outputs[0].shape != [1, 4, 11]):
                raise ValueError("Loaded ONNX graph has a different input/output contract")
            self._state, self._reason = "ready", "verified_runtime_graph_loaded"
        except Exception as error:
            self._session = None
            self._state, self._reason = "unavailable", type(error).__name__ + ": " + str(error)[:220]

    def availability(self) -> dict[str, Any]:
        with self._lock:
            return {"available": self._state == "ready" and self._session is not None,
                    "state": self._state, "reason": self._reason, "model_bundle_sha256": self._manifest_sha,
                    "model_sha256": MODEL_SHA, "operating_rule_sha256": RULE_SHA,
                    "runtime_policy_sha256": self._policy_sha, "runtime_scope": "ONNX_CPU_runtime_only_Pi_unmeasured"}

    def _base(self) -> dict[str, Any]:
        return {"model_bundle_sha256": self._manifest_sha, "operating_rule_sha256": RULE_SHA}

    def _process(self, wav_bytes: bytes) -> dict[str, Any]:
        if not isinstance(wav_bytes, bytes) or not 44 <= len(wav_bytes) <= MAX_WAV_BYTES:
            return {**self._base(), "status": "incomplete", "predicted_code": None, "min_score_raw": None,
                    "metadata": {"reason": "invalid_wav", "neural_passes": 0,
                                 "physical_presence_verified": False, "attendance_authority": False}}
        try:
            prepared = self._audio.prepare_capture(wav_bytes)
        except self._audio.AudioSignalError as error:
            return {**self._base(), "status": "ambiguous" if error.code == "cue_ambiguous" else "incomplete",
                    "predicted_code": None, "min_score_raw": None,
                    "metadata": {"reason": error.code, "signal_details": error.details, "neural_passes": 0,
                                 "physical_presence_verified": False, "attendance_authority": False}}
        logits = self._session.run(["logits"], {"mel": self._front(prepared.pcm)})[0]
        if logits.dtype != self._np.float32 or logits.shape != (1, 4, 11) or not self._np.isfinite(logits).all():
            raise ValueError("Invalid digit receiver output")
        decoded = self._verify.decode_logits(logits[0])
        return {**self._base(), "status": "decoded", "predicted_code": decoded["decoded_code"],
                "min_score_raw": decoded["minimum_digit_score"],
                "metadata": {**prepared.metadata, **decoded, "model_sha256": MODEL_SHA,
                             "runtime_policy_sha256": self._policy_sha, "minimum_score_raw_default": .5,
                             "expected_code_received": False, "logits": logits[0].tolist(), "neural_passes": 1,
                             "runtime": "onnxruntime_cpu", "physical_presence_verified": False, "attendance_authority": False}}

    def process(self, wav_bytes: bytes) -> dict[str, Any]:
        with self._lock:
            if self._state != "ready" or self._session is None:
                return {**self._base(), "status": "unavailable", "predicted_code": None, "min_score_raw": None,
                        "metadata": {"reason": self._reason, "neural_passes": 0,
                                     "physical_presence_verified": False, "attendance_authority": False}}
            try:
                return self._process(wav_bytes)
            except Exception as error:
                self._session = None
                self._state, self._reason = "unavailable", type(error).__name__ + ": " + str(error)[:220]
                return {**self._base(), "status": "error", "predicted_code": None, "min_score_raw": None,
                        "metadata": {"reason": self._reason, "physical_presence_verified": False, "attendance_authority": False}}

    def close(self) -> None:
        with self._lock:
            self._session = self._front = self._audio = self._verify = None
            self._state, self._reason = "closed", "closed_by_owner"
