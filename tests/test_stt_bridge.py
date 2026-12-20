"""Focused Stage 6.5 offline tests for freefall.audio.stt_bridge."""

from __future__ import annotations

import asyncio

from freefall.audio.stt import MissingSTTKey
from freefall.audio.stt_bridge import MAX_AUDIO_BYTES, SttBridgeRequest, run_stt_request


class _StubSTT:
    name = "stub:stt"

    def __init__(self, text: str = "", *, exc: Exception | None = None, delay_s: float = 0.0):
        self._text = text
        self._exc = exc
        self._delay_s = delay_s
        self.calls = 0

    async def transcribe(self, pcm: bytes, rate: int) -> str:
        self.calls += 1
        if self._delay_s:
            await asyncio.sleep(self._delay_s)
        if self._exc is not None:
            raise self._exc
        return self._text


def test_stt_bridge_validation_consent_limits_and_loopback():
    pcm = b"\x01\x02" * 800

    # Cloud consent required for OpenAI/Gemini before sending audio off-device.
    no_consent = asyncio.run(run_stt_request(SttBridgeRequest(stt_spec="openai:gpt-4o-mini-transcribe", pcm16=pcm)))
    assert not no_consent["ok"]
    assert no_consent["error_kind"] == "cloud_consent_required"

    # Empty, odd-byte, invalid-rate, and >2 MiB audio rejected.
    assert asyncio.run(run_stt_request(SttBridgeRequest(stt_spec="fake:hello", pcm16=b"")))["error_kind"] == "empty_audio"
    assert (
        asyncio.run(run_stt_request(SttBridgeRequest(stt_spec="fake:hello", pcm16=b"\x01\x02\x03")))["error_kind"]
        == "unsupported_audio"
    )
    assert (
        asyncio.run(run_stt_request(SttBridgeRequest(stt_spec="fake:hello", pcm16=pcm, sample_rate_hz=4000)))[
            "error_kind"
        ]
        == "unsupported_audio"
    )
    huge = b"\x00\x00" * (MAX_AUDIO_BYTES // 2 + 10)
    assert (
        asyncio.run(run_stt_request(SttBridgeRequest(stt_spec="fake:hello", pcm16=huge)))["error_kind"]
        == "unsupported_audio"
    )

    # Local whisper refuses non-loopback endpoints.
    bad_local = asyncio.run(
        run_stt_request(
            SttBridgeRequest(
                stt_spec="whisper-local:whisper-1",
                pcm16=pcm,
                endpoint="https://evil.example.com/v1",
            )
        )
    )
    assert not bad_local["ok"]
    assert "127.0.0.1" in bad_local["message"]


def test_stt_bridge_transcription_errors_timeouts_and_redaction(monkeypatch):
    pcm = b"\x01\x02" * 1600
    monkeypatch.setenv("OPENAI_API_KEY", "sk-stt-secret-test-999999")

    ok = asyncio.run(
        run_stt_request(
            SttBridgeRequest(
                stt_spec="openai:gpt-4o-mini-transcribe",
                pcm16=pcm,
                language="en",
                cloud_consent=True,
            ),
            stt_override=_StubSTT("  Open Chrome and search Rust "),
        )
    )
    assert ok["ok"]
    assert ok["text"] == "Open Chrome and search Rust"
    assert ok["language"] == "en"

    # Unrecognized / blank transcription reported explicitly.
    blank = asyncio.run(
        run_stt_request(
            SttBridgeRequest(stt_spec="whisper-local:whisper-1", pcm16=pcm),
            stt_override=_StubSTT("   "),
        )
    )
    assert not blank["ok"]
    assert blank["error_kind"] == "speech_not_recognized"

    # Secret scrubbing and MissingSTTKey mapping.
    key_err = asyncio.run(
        run_stt_request(
            SttBridgeRequest(stt_spec="openai:gpt-4o-mini-transcribe", pcm16=pcm, cloud_consent=True),
            stt_override=_StubSTT(exc=MissingSTTKey("openai:gpt-4o-mini-transcribe")),
        )
    )
    assert not key_err["ok"]
    assert key_err["error_kind"] == "missing_api_key"

    leak_err = asyncio.run(
        run_stt_request(
            SttBridgeRequest(stt_spec="openai:gpt-4o-mini-transcribe", pcm16=pcm, cloud_consent=True),
            stt_override=_StubSTT(exc=RuntimeError("Bearer sk-stt-secret-test-999999 failed")),
        )
    )
    assert not leak_err["ok"]
    assert "sk-stt-secret-test-999999" not in leak_err["message"]

    # Timeout handled cleanly.
    timeout_res = asyncio.run(
        run_stt_request(
            SttBridgeRequest(stt_spec="whisper-local:whisper-1", pcm16=pcm, timeout_s=0.05),
            stt_override=_StubSTT("late", delay_s=0.3),
        )
    )
    assert not timeout_res["ok"]
    assert timeout_res["error_kind"] == "timeout"


def test_stt_bridge_rejects_control_and_bidi_characters():
    pcm = b"\x01\x02" * 800
    for bad_text in ("open\x00chrome", "click\x07save", "open\u202ecmd"):
        res = asyncio.run(
            run_stt_request(
                SttBridgeRequest(stt_spec="whisper-local:whisper-1", pcm16=pcm),
                stt_override=_StubSTT(bad_text),
            )
        )
        assert not res["ok"]
        assert res["error_kind"] == "invalid_stt_response"


def test_sec_l4_whisper_local_bridge_rejects_invalid_and_non_loopback_urls_before_stt():
    pcm = b"\x01\x02" * 800
    for bad_url in (
        "https://evil.example.com/v1",
        "http://localhost:8178/v1",
        "http://user:pass@127.0.0.1:8178/v1",
        "ftp://127.0.0.1:8178/v1",
    ):
        stub = _StubSTT("should never be reached")
        res = asyncio.run(
            run_stt_request(
                SttBridgeRequest(stt_spec="whisper-local:whisper-1", pcm16=pcm, endpoint=bad_url),
                stt_override=stub,
            )
        )
        assert not res["ok"], f"expected rejection for {bad_url}"
        assert res["error_kind"] == "provider_error"
        assert stub.calls == 0, f"STT override should not execute for invalid URL {bad_url}"
