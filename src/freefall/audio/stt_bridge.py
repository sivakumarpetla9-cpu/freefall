"""Subprocess STT bridge reusing `freefall.audio.stt` for Windows Stage 6.5.

Accepts bounded mono PCM16 audio via stdin JSON (`pcm16_hex`), validates format,
cloud-consent, endpoint security, and timeout constraints, delegates to
`make_stt` (`openai`, `gemini`, `whisper-local`, `fake`), and emits a redacted
JSON response on stdout without touching local disk or downloading models.
"""

from __future__ import annotations

import asyncio
import json
import sys
from dataclasses import dataclass
from typing import Any

import httpx

from ..config import Config, check_base_url, split_spec
from ..redact import redact, remember_secret
from .stt import AudioTooLong, LocalURLError, MissingSTTKey, STT, loopback_url, make_stt, normalize_language

ALLOWED_STT_VENDORS = frozenset({"openai", "gemini", "whisper-local", "fake"})
CLOUD_STT_VENDORS = frozenset({"openai", "gemini"})
MAX_AUDIO_BYTES = 2 * 1024 * 1024
MAX_TIMEOUT_S = 60.0
MIN_RATE = 8_000
MAX_RATE = 48_000
MAX_TEXT_CHARS = 512


@dataclass
class SttBridgeRequest:
    stt_spec: str
    pcm16: bytes
    sample_rate_hz: int = 16_000
    language: str = ""
    endpoint: str | None = None
    timeout_s: float = 20.0
    cloud_consent: bool = False


async def run_stt_request(
    req: SttBridgeRequest, *, stt_override: STT | None = None
) -> dict[str, Any]:
    vendor, _model = split_spec(req.stt_spec)
    vendor = vendor.strip().lower()
    if vendor not in ALLOWED_STT_VENDORS and stt_override is None:
        return {
            "ok": False,
            "error_kind": "unsupported_audio",
            "message": f"unsupported STT vendor {vendor!r}",
        }
    if vendor in CLOUD_STT_VENDORS and not req.cloud_consent:
        return {
            "ok": False,
            "error_kind": "cloud_consent_required",
            "message": "cloud STT consent required before uploading audio",
        }
    if not (MIN_RATE <= int(req.sample_rate_hz) <= MAX_RATE):
        return {
            "ok": False,
            "error_kind": "unsupported_audio",
            "message": f"unsupported sample rate {req.sample_rate_hz}",
        }
    if not req.pcm16:
        return {
            "ok": False,
            "error_kind": "empty_audio",
            "message": "empty audio recording",
        }
    if len(req.pcm16) > MAX_AUDIO_BYTES or len(req.pcm16) % 2 != 0:
        return {
            "ok": False,
            "error_kind": "unsupported_audio",
            "message": "audio buffer invalid or exceeds 2 MiB limit",
        }

    cfg = Config()
    cfg.stt = req.stt_spec
    if req.language:
        try:
            cfg.stt_language = normalize_language(req.language)
        except ValueError as exc:
            return {"ok": False, "error_kind": "invalid_response", "message": str(exc)}
    if req.endpoint and vendor not in ("whisper-local", "fake"):
        try:
            check_base_url(vendor, req.endpoint)
            cfg.base_urls[vendor] = req.endpoint.rstrip("/")
        except ValueError as exc:
            return {"ok": False, "error_kind": "provider_error", "message": str(exc)}
    elif req.endpoint and vendor == "whisper-local":
        try:
            cfg.base_urls["whisper-local"] = loopback_url(req.endpoint)
        except LocalURLError as exc:
            return {"ok": False, "error_kind": "provider_error", "message": redact(str(exc))}

    key = cfg.api_key(vendor) if vendor in CLOUD_STT_VENDORS else None
    if key:
        remember_secret(key)

    try:
        stt = stt_override or make_stt(req.stt_spec, cfg)
    except (ValueError, LocalURLError) as exc:
        return {"ok": False, "error_kind": "provider_error", "message": redact(str(exc))}

    timeout_s = max(0.05, min(float(req.timeout_s), MAX_TIMEOUT_S))
    try:
        text = await asyncio.wait_for(stt.transcribe(req.pcm16, req.sample_rate_hz), timeout=timeout_s)
    except MissingSTTKey as exc:
        return {"ok": False, "error_kind": "missing_api_key", "message": redact(str(exc))}
    except (asyncio.TimeoutError, TimeoutError, httpx.TimeoutException):
        return {
            "ok": False,
            "error_kind": "timeout",
            "message": f"STT request timed out after {timeout_s:.1f}s",
        }
    except (AudioTooLong, LocalURLError, ValueError) as exc:
        return {"ok": False, "error_kind": "provider_error", "message": redact(str(exc))}
    except Exception as exc:
        return {"ok": False, "error_kind": "provider_error", "message": redact(str(exc))}

    raw_text = str(text or "")
    if any(
        (ord(ch) < 32 and ch not in ("\n", "\r", "\t"))
        or ord(ch) == 127
        or 0x200B <= ord(ch) <= 0x200F
        or 0x202A <= ord(ch) <= 0x202E
        or ord(ch) == 0xFEFF
        for ch in raw_text
    ):
        return {
            "ok": False,
            "error_kind": "invalid_stt_response",
            "message": "STT output contained control or bidi characters",
        }
    cleaned = " ".join(raw_text.split())[:MAX_TEXT_CHARS]
    if not cleaned:
        return {
            "ok": False,
            "error_kind": "speech_not_recognized",
            "message": "no speech recognized in recording",
        }
    return {
        "ok": True,
        "text": cleaned,
        "confidence": None,
        "language": getattr(cfg, "stt_language", "") or None,
        "provider": getattr(stt, "name", req.stt_spec),
    }


def _main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        raw_hex = str(payload.get("pcm16_hex", ""))
        pcm = bytes.fromhex(raw_hex) if raw_hex else b""
        req = SttBridgeRequest(
            stt_spec=str(payload.get("stt_spec", "openai:gpt-4o-mini-transcribe")),
            pcm16=pcm,
            sample_rate_hz=int(payload.get("sample_rate_hz", 16_000)),
            language=str(payload.get("language", "")),
            endpoint=payload.get("endpoint"),
            timeout_s=float(payload.get("timeout_s", 20.0)),
            cloud_consent=bool(payload.get("cloud_consent", False)),
        )
        out = asyncio.run(run_stt_request(req))
    except Exception as exc:  # pragma: no cover - defensive top-level wrapper
        out = {"ok": False, "error_kind": "invalid_response", "message": redact(str(exc))}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
