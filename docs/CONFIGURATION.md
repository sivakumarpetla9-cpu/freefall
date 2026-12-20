# Freefall for Windows — Configuration Reference

This reference documents all implemented Windows configuration options, precedence rules, credential storage, and schema bounds verified in Freefall v0.2.0.

> **Security Note:** Never place API keys, bearer tokens, or passwords in JSON configuration files or CLI flags. CLI flags such as `--api-key`, `--key`, or `--token` are explicitly rejected (`exit 2`).

---

## 1. Configuration File Location & Schema

Default profile path (`clients/core/src/setup_profile.rs`):

```text
%USERPROFILE%\.freefall\windows-setup.json
```

Override with `--config-path PATH` on `freefall-windows setup`, `freefall-windows agent`, or `/setup --config-path PATH`.

`SetupProfile` uses strict validation (`version: 1`, `MAX_SETUP_PROFILE_BYTES = 32768`, `#[serde(deny_unknown_fields)]`):

| Field | Type | Default | Constraints / Notes |
|---|---|---|---|
| `version` | `u32` | `1` | Must equal `1` |
| `default_mode` | `string` | `"dry-run"` | `"dry-run"`, `"guide"`, or `"background"` (`"drive"` rejected) |
| `offline_planner` | `bool` | `false` | Set `true` to run deterministic Stage 5 planner without AI API calls |
| `ai_provider` | `string` | `"openai"` | `"openai"` or `"gemini"` |
| `ai_model` | `string \| null` | `null` | Uses provider default when `null` |
| `ai_endpoint` | `string \| null` | `null` | Must be `https://...` for remote hosts or loopback `http://127.0.0.1` |
| `python_path` | `string \| null` | `null` | Optional explicit `python.exe` override |
| `mic_consent` | `bool` | `false` | Must be `true` (or passed via `--mic-consent` / `/voice consent on`) to record audio |
| `cloud_stt_consent` | `bool` | `false` | Required when `stt_provider` is `"openai"` or `"gemini"` |
| `stt_provider` | `string` | `"whisper-local"` | `"whisper-local"`, `"openai"`, or `"gemini"` (`"fake"` rejected in saved JSON) |
| `stt_model` | `string \| null` | `null` | Optional STT model override |
| `stt_endpoint` | `string \| null` | `null` | `"whisper-local"` allows loopback `http://127.0.0.1` only |
| `stt_language` | `string \| null` | `null` | Optional ISO language hint (e.g. `"en"`, `"es"`) |
| `confirm_transcript` | `bool` | `true` | Require user `[y/N]` approval of recognized text before acting |
| `tts_enabled` | `bool` | `false` | Enables spoken summaries in `agent` |
| `tts_voice` | `string \| null` | `null` | Optional Windows SAPI5 voice substring |
| `tts_rate` | `f32` | `1.0` | Valid range `0.5..=2.0` |
| `tts_volume` | `u8` | `100` | Valid range `0..=100` |
| `mcp_config_path` | `string \| null` | `null` | Optional path to explicit MCP JSON config |
| `use_saved_credentials` | `bool` | `false` | Whether to check Windows Credential Manager when env var is unset |

Any unrecognized field (for example `"api_key": "..."`) fails profile loading immediately.

---

## 2. AI Provider Configuration & API Key Handling

### Providers, Defaults & CLI Overrides

| Option | OpenAI (`--provider openai`) | Gemini (`--provider gemini`) |
|---|---|---|
| Default model | `gpt-4o-mini` | `gemini-2.5-flash` |
| Default endpoint | `https://api.openai.com/v1` | `https://generativelanguage.googleapis.com/v1beta` |
| Primary env var | `OPENAI_API_KEY` | `GEMINI_API_KEY` (fallback: `GOOGLE_API_KEY`) |
| Credential target | `freefall/windows/openai` | `freefall/windows/gemini` |

CLI flags override saved profile defaults:

```powershell
freefall-windows agent --provider openai --model gpt-4o-mini
freefall-windows agent --provider gemini --model gemini-2.5-flash
freefall-windows agent --offline-planner
```

### API Key Resolution Priority (`resolve_api_key_with_store`)

1. **Process Environment Variable** (`OPENAI_API_KEY`, or `GEMINI_API_KEY` / `GOOGLE_API_KEY`) — checked first.
2. **Per-User Windows Credential Manager** (`WinCredStore` using `CRED_TYPE_GENERIC` + DPAPI under `freefall/windows/<provider>`) — only consulted if `use_saved_credentials: true` in `windows-setup.json` (enabled during `freefall-windows setup` or via saved profile).
3. **Interactive TTY Prompt** (masked echo during `agent` startup if cloud mode is selected and no key was found).

Set keys cleanly per session in PowerShell without persisting plaintext:

```powershell
$env:OPENAI_API_KEY = Read-Host "OpenAI API key" -MaskInput
```

> **Note on Service Access:** External cloud AI calls (`openai`, `gemini`) require valid third-party credentials and network connectivity. The offline Stage 5 planner (`--offline-planner`) and fake backend (`--fake`) require no credentials or network.

---

## 3. Python Runtime Selection

`resolve_python_with_roots` (`clients/core/src/transport.rs`) searches **deterministically** in this order (without scanning arbitrary `PATH` entries or silently downloading Python):

1. Explicit `--python PATH` flag (fails closed if missing or not a file).
2. `FREEFALL_PYTHON` environment variable (fails closed if set and invalid).
3. Bundled MSI runtime relative to `freefall-windows.exe` (`..\brain\python\python.exe` or `brain\python\python.exe`).
4. Workspace `.venv\Scripts\python.exe` walking up at most 6 ancestor directories from the current directory or executable.

Example explicit override:

```powershell
freefall-windows agent --python "C:\path\to\python.exe"
```

---

## 4. STT, Microphone & Cloud Consent

- **Microphone consent:** Disabled by default (`mic_consent: false`). Enable with `--mic-consent`, saved profile (`freefall-windows setup`), or inside the REPL with `/voice consent on`.
- **Cloud STT consent:** Disabled by default (`cloud_stt_consent: false`). Required whenever `--stt openai` or `--stt gemini` is used.
- **Local Whisper (`--stt whisper-local`):** Default STT mode. Sends audio only to a loopback `http://127.0.0.1:...` endpoint validated via `loopback_url`; non-loopback HTTP/HTTPS endpoints, redirects, and proxy env overrides are rejected fail-closed (`SEC-L4`).
- **Transcript confirmation:** Enabled by default (`--confirm-transcript`). Disable only intentionally with `--no-confirm-transcript`.

See [Voice & Speech Guide](VOICE.md) for full WinMM limits and REPL controls.

---

## 5. TTS Settings

- Native backend: `windows-sapi` (`WinSapiTts` using Windows `ISpVoice`).
- CLI flags: `--tts`, `--tts-voice NAME`, `--tts-rate 0.5..2.0`, `--tts-volume 0..100`.
- REPL controls: `/tts on`, `/tts off`, `/tts stop`, `/tts status`.
- Note: Interactive REPL playback runs asynchronously (`wait_for_completion = false`, `PERF-01`) so `freefall>` stays responsive, while `Esc` twice, `Ctrl+C`, `/tts stop`, and `/quit` immediately purge active speech. One-shot `--agent --text "..."` waits for TTS completion before exiting.

---

## 6. MCP Configuration

MCP servers are **only** loaded from an explicitly provided regular non-symlink JSON file:

```powershell
freefall-windows agent --mcp-config C:\path\to\mcp.json
```

Freefall never auto-discovers MCP configs from CWD, `%USERPROFILE%`, or system directories. See [MCP Integration Guide](MCP.md) for the exact JSON schema, server approval (`approved: true`), `env_vars` secret injection, and tool permission rules.
