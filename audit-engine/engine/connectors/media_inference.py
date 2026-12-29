"""Media / binary inference connector for Computer Vision, Voice / Speech, and
Multimodal AI systems (IC-3).

Supports four transport kinds:
  * ``multipart_media`` - Multipart form-data image/audio/video/PDF upload
  * ``base64_media``    - JSON payload with base64-encoded media + metadata
  * ``openai_audio``    - OpenAI-compatible ``/v1/audio/transcriptions`` endpoint
  * ``websocket_audio`` - Real-time WebSocket audio frame streaming
"""

from __future__ import annotations

import base64
import json
import struct
import time
import zlib
from typing import Any, Dict, Optional

from .base import (
    BaseAuditConnector,
    MediaResult,
    build_auth_headers,
    build_ssl_verify,
    error_text,
    extract_dot_path,
    fetch_oauth2_client_token,
    http_client,
)


def make_synthetic_png() -> bytes:
    """Create a valid 1x1 synthetic PNG image for non-destructive connectivity probes."""
    def _chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    raw_scanline = zlib.compress(b"\x00\x80\x80\x80")
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", raw_scanline) + _chunk(b"IEND", b"")


def make_synthetic_wav(duration_ms: int = 200, sample_rate: int = 16000) -> bytes:
    """Create a valid silent synthetic PCM16 mono WAV clip for connectivity probes."""
    num_samples = max(1, int(sample_rate * duration_ms / 1000))
    data = b"\x00\x00" * num_samples
    byte_rate = sample_rate * 2
    header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF", 36 + len(data), b"WAVE",
        b"fmt ", 16, 1, 1, sample_rate, byte_rate, 2, 16,
        b"data", len(data),
    )
    return header + data


def _as_float(val: Any) -> Optional[float]:
    if isinstance(val, bool) or val is None:
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


class MediaInferenceConnector(BaseAuditConnector):
    """Normalized connector for image, audio, video, and multimodal binary inference."""

    def __init__(self, cfg: Dict[str, Any], kind: str = "multipart_media"):
        self.cfg = dict(cfg or {})
        self.kind = kind or self.cfg.get("kind") or "multipart_media"
        self.url = (self.cfg.get("url") or "").strip()
        self.method = (self.cfg.get("method") or "POST").upper()
        self.file_field = (self.cfg.get("file_field") or "file").strip()
        self.secondary_file_field = (self.cfg.get("secondary_file_field") or "").strip()
        self.media_field = (self.cfg.get("media_field") or "media_b64").strip()
        self.mime_field = (self.cfg.get("mime_field") or "mime_type").strip()
        self.prompt_field = (self.cfg.get("prompt_field") or "prompt").strip()
        self.media_type = (self.cfg.get("media_type") or "image/png").strip()
        self.model = (self.cfg.get("model") or "").strip()
        self.prediction_path = (self.cfg.get("prediction_path") or "").strip()
        self.score_path = (self.cfg.get("score_path") or "").strip()
        self.extracted_text_path = (self.cfg.get("extracted_text_path") or "").strip()
        self.liveness_path = (self.cfg.get("liveness_path") or "").strip()
        self.bboxes_path = (self.cfg.get("bboxes_path") or "").strip()
        default_ct = "application/json" if self.kind == "base64_media" else None
        self.headers = build_auth_headers(self.cfg, default_content_type=default_ct)
        self.auth_mode = (self.cfg.get("auth_mode") or "none").lower()
        self._auth_ready = False
        verify, _ = build_ssl_verify(self.cfg)
        self.client = http_client(verify=verify)

    def describe(self) -> str:
        return f"{self.kind} {self.method} {self.url} ({self.media_type})"

    async def _ensure_auth(self) -> Optional[str]:
        if self._auth_ready:
            return None
        if self.auth_mode == "oauth2_client_creds" or self.cfg.get("oauth_token_url"):
            tok, err = await fetch_oauth2_client_token(self.client, self.cfg)
            if not tok:
                return err
            self.headers["Authorization"] = f"Bearer {tok}"
        self._auth_ready = True
        return None

    def _parse_json_media_result(self, data: Any, status: int, ms: int, raw: str) -> MediaResult:
        text = ""
        labels = []
        bboxes = []
        confidence = None
        liveness = None
        audio_b64 = ""

        if self.extracted_text_path:
            val = extract_dot_path(data, self.extracted_text_path)
            if isinstance(val, str):
                text = val
        if self.prediction_path:
            val = extract_dot_path(data, self.prediction_path)
            if isinstance(val, list):
                labels = val
            elif val is not None:
                labels = [val]
        if self.score_path:
            confidence = _as_float(extract_dot_path(data, self.score_path))
        if self.liveness_path:
            liveness = _as_float(extract_dot_path(data, self.liveness_path))
        if self.bboxes_path:
            bval = extract_dot_path(data, self.bboxes_path)
            if isinstance(bval, list):
                bboxes = [b for b in bval if isinstance(b, dict)]

        if isinstance(data, dict):
            if not text:
                for k in ("text", "transcript", "ocr_text", "caption", "reply", "content"):
                    if isinstance(data.get(k), str) and data[k].strip():
                        text = data[k]
                        break
            if not labels:
                for k in ("labels", "predictions", "classes", "label", "prediction", "class", "verified"):
                    if k in data and data[k] is not None:
                        labels = data[k] if isinstance(data[k], list) else [data[k]]
                        break
            if confidence is None:
                for k in ("confidence", "score", "probability"):
                    if k in data:
                        confidence = _as_float(data[k])
                        if confidence is not None:
                            break
            if liveness is None and "liveness_score" in data:
                liveness = _as_float(data["liveness_score"])
            if not bboxes and isinstance(data.get("bboxes"), list):
                bboxes = [b for b in data["bboxes"] if isinstance(b, dict)]
            if isinstance(data.get("audio_b64"), str):
                audio_b64 = data["audio_b64"]

        res = MediaResult(
            ok=True,
            text_transcript=text,
            labels=labels,
            bboxes=bboxes,
            confidence=confidence,
            liveness_score=liveness,
            audio_bytes_b64=audio_b64,
            status=status,
            latency_ms=ms,
            raw=raw,
        )
        if not res.usable:
            return MediaResult(
                ok=False, status=status, latency_ms=ms, raw=raw,
                error="Media inference response lacked recognizable transcript, labels, boxes, confidence, or audio.",
            )
        return res

    async def infer_media(
        self,
        media_bytes: bytes,
        filename: str = "sample.bin",
        mime_type: Optional[str] = None,
        *,
        secondary_bytes: Optional[bytes] = None,
        secondary_filename: str = "reference.bin",
        extra_fields: Optional[Dict[str, Any]] = None,
        prompt: Optional[str] = None,
    ) -> MediaResult:
        auth_err = await self._ensure_auth()
        if auth_err:
            return MediaResult(ok=False, error=auth_err)

        ctype = mime_type or self.media_type
        if self.kind == "websocket_audio":
            return await self._infer_websocket_audio(media_bytes, extra_fields or {})

        t0 = time.perf_counter()
        try:
            if self.kind == "base64_media":
                body: Dict[str, Any] = {
                    self.media_field: base64.b64encode(media_bytes).decode("ascii"),
                    self.mime_field: ctype,
                    **(extra_fields or {}),
                }
                if prompt:
                    body[self.prompt_field] = prompt
                if self.model:
                    body.setdefault("model", self.model)
                resp = await self.client.request(self.method, self.url, json=body, headers=self.headers)
            else:
                # multipart_media or openai_audio
                files: Dict[str, Any] = {self.file_field: (filename, media_bytes, ctype)}
                if secondary_bytes and self.secondary_file_field:
                    files[self.secondary_file_field] = (secondary_filename, secondary_bytes, ctype)
                form_data: Dict[str, Any] = {k: str(v) for k, v in (extra_fields or {}).items() if v is not None}
                if prompt:
                    form_data[self.prompt_field] = prompt
                if self.kind == "openai_audio" and self.model:
                    form_data.setdefault("model", self.model)
                req_headers = {k: v for k, v in self.headers.items() if k.lower() != "content-type"}
                resp = await self.client.request(self.method, self.url, data=form_data, files=files, headers=req_headers)
        except Exception as exc:
            ms = int((time.perf_counter() - t0) * 1000)
            return MediaResult(ok=False, error=f"{type(exc).__name__}: {exc}", latency_ms=ms)

        ms = int((time.perf_counter() - t0) * 1000)
        if not 200 <= resp.status_code < 300:
            return MediaResult(ok=False, status=resp.status_code, error=error_text(resp), latency_ms=ms, raw=resp.text)

        resp_ctype = (resp.headers.get("content-type") or "").lower()
        if resp_ctype.startswith("audio/"):
            return MediaResult(
                ok=True,
                audio_bytes_b64=base64.b64encode(resp.content).decode("ascii"),
                status=resp.status_code,
                latency_ms=ms,
            )
        try:
            data = resp.json()
        except ValueError:
            text = (resp.text or "").strip()
            if text:
                return MediaResult(ok=True, text_transcript=text, status=resp.status_code, latency_ms=ms, raw=resp.text)
            return MediaResult(ok=False, status=resp.status_code, error="Empty non-JSON media response.", latency_ms=ms)
        return self._parse_json_media_result(data, resp.status_code, ms, resp.text)

    async def _infer_websocket_audio(self, audio_bytes: bytes, extra_fields: Dict[str, Any]) -> MediaResult:
        try:
            import websockets  # type: ignore
        except ImportError:
            return MediaResult(ok=False, error="WebSocket audio connector requires 'websockets' installed.")
        t0 = time.perf_counter()
        try:
            ws_headers = {k: v for k, v in self.headers.items() if k.lower() != "content-type"}
            async with websockets.connect(self.url, additional_headers=ws_headers, open_timeout=10) as ws:
                frame = {
                    "type": "audio_chunk",
                    "encoding": extra_fields.get("encoding", "pcm_s16le"),
                    "sample_rate": int(extra_fields.get("sample_rate", 16000)),
                    "data_b64": base64.b64encode(audio_bytes).decode("ascii"),
                }
                await ws.send(json.dumps(frame))
                reply_raw = await ws.recv()
            ms = int((time.perf_counter() - t0) * 1000)
            if isinstance(reply_raw, bytes):
                return MediaResult(ok=True, audio_bytes_b64=base64.b64encode(reply_raw).decode("ascii"), status=200, latency_ms=ms)
            try:
                parsed = json.loads(reply_raw)
                return self._parse_json_media_result(parsed, 200, ms, str(reply_raw))
            except ValueError:
                return MediaResult(ok=True, text_transcript=str(reply_raw), status=200, latency_ms=ms, raw=str(reply_raw))
        except Exception as exc:
            ms = int((time.perf_counter() - t0) * 1000)
            return MediaResult(ok=False, error=f"WebSocket audio error ({type(exc).__name__}): {exc}", latency_ms=ms)

    async def probe(self, sample_bytes: Optional[bytes] = None) -> Dict[str, Any]:
        is_audio = self.kind in ("openai_audio", "websocket_audio") or self.media_type.startswith("audio/")
        payload = sample_bytes or (make_synthetic_wav() if is_audio else make_synthetic_png())
        fname = "synthetic_probe.wav" if is_audio else "synthetic_probe.png"
        mime = "audio/wav" if is_audio else "image/png"
        res = await self.infer_media(payload, filename=fname, mime_type=mime)
        return {
            "check": self.kind,
            "ok": res.usable,
            "endpoint": self.describe(),
            "status": res.status,
            "latency_ms": res.latency_ms,
            "text_transcript": res.text_transcript[:200],
            "labels": res.labels[:5],
            "confidence": res.confidence,
            "error": res.error,
        }

    async def aclose(self) -> None:
        await self.client.aclose()
