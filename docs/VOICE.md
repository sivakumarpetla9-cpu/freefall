# Freefall for Windows — Voice Input & Speech Output Guide

Freefall v0.2.0 supports **push-to-talk** microphone capture via Windows Multimedia (`winmm.dll`), speech-to-text via `freefall.audio.stt_bridge`, and spoken responses via Windows SAPI5 (`ISpVoice`).

> **Privacy Default:** Continuous background listening is disabled. Freefall never opens the microphone until you grant explicit microphone consent and trigger push-to-talk (`/voice` or `/voice start`).

---

## 1. Push-to-Talk Workflow in Agent REPL

### Basic Sequence

```text
freefall> /voice status
[Voice] state=Idle mic_consent=false cloud_consent=false stt=whisper-local confirm_transcript=true
freefall> /voice consent on
[Voice] mic_consent=true
freefall> /voice start
freefall [LISTENING]>
```

Speak your command, then stop and transcribe:

```text
freefall [LISTENING]> /voice stop
```

Or abort recording and immediately zero the in-memory PCM buffer without calling STT:

```text
freefall [LISTENING]> /voice cancel
```

### Interactive Toggle Shorthand (`/voice`)

- When **Idle**: `/voice` starts push-to-talk listening (`freefall [LISTENING]> `) once `mic_consent=true`.
- When **Listening**: `/voice` (or `/voice stop`) stops recording, runs STT, optionally prompts for transcript confirmation, and executes the instruction.

### Launching with Voice Enabled

```powershell
freefall-windows agent --voice --mic-consent --stt whisper-local --tts
```

If `--voice` is passed without `--mic-consent` (and saved `mic_consent` is `false`), Freefall refuses to capture audio until `/voice consent on` is granted.

---

## 2. Microphone Capture Bounds & Hardware Policies

Implemented in `clients/core/src/voice.rs` and `clients/windows/src/win/audio.rs`:

- **Format:** Mono 16-bit PCM (`channels = 1`, `bits_per_sample = 16`), default sample rate `16,000 Hz` (valid `8,000..=48,000 Hz`).
- **Limits:**
  - Default max duration: `30 s` (hard cap: `60 s`)
  - Default max buffer: `960,000` bytes (hard cap: `2 MiB`)
- **No Persistent Audio Recordings:** `save_recordings: false` is enforced fail-closed; raw audio stays only in memory and `RecordedAudio::drop` overwrites `pcm16_le` with volatile zeroes.
- **No-mic / headless environments:** If no Windows recording device is present, text REPL workflows continue normally while `/voice start` returns `microphone unavailable`.

---

## 3. STT Provider Configuration

`PythonSttBackend` invokes `<python> -m freefall.audio.stt_bridge`, encoding mono PCM16 bytes cleanly via preallocated hex (`PERF-03`) and passing options via stdin JSON (any API key is passed solely via child env var):

| STT Provider (`--stt`) | Transport & Security Policy | Consent & Key Requirements |
|---|---|---|
| **`whisper-local`** *(default)* | Validates `--stt-endpoint` via `loopback_url` (`127.0.0.1` HTTP only; non-loopback hosts, URL credentials, redirects, and proxy vars rejected) | No `cloud_consent` required; requires a local Whisper-compatible HTTP server on `127.0.0.1` (not bundled in the MSI) |
| **`openai`** | OpenAI transcription HTTPS API | Requires **`--cloud-consent`** (`cloud_stt_consent: true`) + `OPENAI_API_KEY` |
| **`gemini`** | Gemini transcription HTTPS API | Requires **`--cloud-consent`** (`cloud_stt_consent: true`) + `GEMINI_API_KEY` / `GOOGLE_API_KEY` |

Optional STT flags:
- `--stt-model MODEL`
- `--stt-endpoint URL`
- `--stt-lang CODE` (for example `en`, `es`, `fr`)

> **External Requirements:** `whisper-local` requires you to run your own local Whisper server on `127.0.0.1`; `openai` and `gemini` STT require external API keys and explicit `--cloud-consent`.

---

## 4. Transcript Confirmation

By default (`confirm_transcript: true`), recognized text is displayed and requires explicit confirmation before being sent to planning/execution:

```text
[Transcript] "Read visible text"
Execute recognized command? [y/N]: y
```

- Answering `n` or pressing Enter keeps state `AwaitingTranscriptConfirmation` and executes nothing.
- Empty recordings, silent timeouts, or unintelligible results fail safely without triggering actions.
- Pass `--no-confirm-transcript` only if you intentionally want hands-free execution (tool-level confirmations for risky actions remain enforced).

---

## 5. Windows SAPI5 Text-to-Speech (TTS)

`WinSapiTts` uses native Windows COM `ISpVoice` (`sapi.dll`):

- **Enable at launch:** `--tts [--tts-voice NAME] [--tts-rate 0.5..2.0] [--tts-volume 0..100]`
- **REPL commands:** `/tts on`, `/tts off`, `/tts stop`, `/tts status`
- **Bounds & Sanitization:**
  - Speech rate: `0.5..=2.0` (mapped to SAPI rate `-10..=10`)
  - Volume: `0..=100`
  - Max characters: `1,000` per utterance; secrets matching API key/token patterns are scrubbed before synthesis.
- **Non-blocking interactive playback:** In `freefall-windows agent` REPL, `wait_for_completion` is `false` so you get the `freefall>` prompt immediately while SAPI speaks. Pressing `Esc` twice, `Ctrl+C`, `/tts stop`, or `/quit` calls `purge_now()` immediately. In one-shot `--agent --text "..."`, Freefall waits for speech completion before exiting.

*(Note: Cloud OpenAI/Gemini TTS and custom local TTS enum variants exist in `core/src/tts.rs` configuration types, while `WinSapiTts` is the active Windows CLI playback backend.)*

---

## 6. Troubleshooting Voice Issues

| Symptom | Cause & Resolution |
|---|---|
| `cannot start listening: microphone access consent is required` | Run `/voice consent on` in the REPL, or pass `--mic-consent` (or enable during `freefall-windows setup`). |
| `microphone unavailable` / `WinMM MMSYSERR_NODRIVER` | Check Windows **Settings > System > Sound > Input** and Windows **Privacy & security > Microphone** permissions for desktop apps. |
| `explicit cloud STT consent is required` | Pass `--cloud-consent` when using `--stt openai` or `--stt gemini`, or switch to `--stt whisper-local`. |
| `whisper-local` connection / loopback error | Verify your local Whisper server is listening on `http://127.0.0.1:<port>/...` (note `localhost` or remote URLs fail strict loopback validation). |
| No audio on TTS | Verify Windows output volume is unmuted, `--tts-volume` > 0, and run `freefall-windows setup --non-interactive` to confirm SAPI voices are enumerated. |
