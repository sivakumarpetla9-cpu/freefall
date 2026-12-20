# Changelog

All notable changes to Freefall are documented in this file.

## [0.2.0] — Windows Release Preparation (2026-12-20)

### Added (Windows x64)
- **Native Windows Backend (`clients/windows/src/win/`):** `Windows.Graphics.Capture` screen/per-window capture, Direct3D 11 staging & WIC encoding, Windows UI Automation (`IUIAutomation`) accessibility discovery and safe interaction, `Windows.Media.Ocr` with strict pre-OCR Private-mode password black masking, WinMM push-to-talk audio capture, Windows SAPI5 Text-to-Speech, per-user DPAPI Windows Credential Manager storage (`freefall/windows/`), safe application launcher, and low-level `Esc`-twice / takeover input hooks.
- **Computer-Use Intelligence & Orchestration (`clients/core/src/`):** Unified `ScreenState` separating UIA `#N` targets from non-actionable OCR spans, UIA/visual element grounding, Stage 5 task planner/executor/verifier/recovery, cloud AI task interpretation (`openai`, `gemini`) with prompt-injection sanitization, closed native tool registry (9 approved tools), stdio JSON-RPC `2024-11-05` MCP client (`--mcp-config`), modular voice STT bridge (`whisper-local`, `openai`, `gemini`), and SAPI5 TTS pipeline.
- **Terminal Agent REPL & First-Run Setup Wizard:** Interactive `freefall-windows agent` REPL (`/help`, `/setup`, `/read`, `/tools`, `/target`, `/voice`, `/mcp`, `/tts`, `/quit`), headless fail-closed `--agent --text "..."` mode, and `freefall-windows setup` saving non-secret defaults to `%USERPROFILE%\.freefall\windows-setup.json`.
- **Per-User Windows Installer (`clients/windows/packaging/`):** WiX 5.0.2 `Scope="perUser"` MSI bundling CPython `3.13.18` (`35` pinned binary wheels, precompiled bytecode, zero build-machine path leaks) and Start Menu shortcut (`Freefall Agent`).
- **Windows Documentation Suite:** Root [README.md](README.md) updates plus [docs/INSTALLATION.md](docs/INSTALLATION.md), [docs/QUICKSTART.md](docs/QUICKSTART.md), [docs/CONFIGURATION.md](docs/CONFIGURATION.md), [docs/VOICE.md](docs/VOICE.md), [docs/MCP.md](docs/MCP.md), [docs/SECURITY.md](docs/SECURITY.md), [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md), and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

### Changed & Optimized (Stage 7.6)
- Interactive REPL TTS runs asynchronously (`wait_for_completion = false`) with instant `purge_now()` cancellation, cutting `--tts` REPL turn latency from `~2.65 s` to `~149 ms` on warm turns.
- Added `LocalTransport` single-use raw capture/BGRA handoff (`grab_local`, `take_last_bgra`, `attach_private_ocr_shared`) eliminating duplicate `WinCapture`/`WinAx` initialization and redundant JPEG compression (`-21.59 MB` to `-22.74 MB` private commit reduction).
- Replaced per-byte STT PCM hex formatting with preallocated hex LUT encoding, removed duplicate UIA table clones and bounded `Client` history vectors (`MAX_CLIENT_HISTORY = 200`), and consolidated `setup` Python probes into one invocation.

### Security (Stages 3, 6.7, 7.5R)
- Per-launch loopback WebSocket authentication, nonce anti-replay, and server-side consent/confirmation enforcement; blocked CLI `drive` mode and `--api-key`/`--key`/`--token` flags.
- Subprocess parent environment isolation (`cmd.env_clear()`) for MCP servers and launched apps, non-UNC/non-symlink MCP path validation, hardened launcher trusted search dirs (excluding user-writable `%LOCALAPPDATA%\Programs`), volatile memory zeroing on `ApiKey`/`McpSecret`/`RecordedAudio`, strict loopback enforcement on `whisper-local` STT endpoints, bounded `10 s` Python probe timeouts, and tightened Windows ACLs on `%USERPROFILE%\.freefall`.

### Known Limitations
- **Unsigned Windows Artifacts:** `Freefall-0.2.0-x64.msi` and `freefall-windows.exe` are currently **not Authenticode-signed**.
- **Clean Windows 11 Validation Blocked:** Stage 7.7 clean-machine installation/functional/lifecycle validation has **not** yet been executed due to lack of a clean Windows 11 VM/Sandbox on the development host.
- **Persistent Python AI Worker Deferred:** `PERF-04` stays single-shot per AI call to preserve strict credential isolation and minimal idle RAM on 8 GB hosts.
