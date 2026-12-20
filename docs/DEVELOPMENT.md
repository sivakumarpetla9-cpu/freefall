# Freefall for Windows — Developer Guide

This guide covers building, testing, and packaging Freefall v0.2.0 from source on Windows 11 x64 (validated on an 8 GB RAM host).

---

## 1. Repository Structure

```text
C:\dev\freefall\
├── src\freefall\                # Python brain, HTTP/WS server, AI/STT adapters
├── clients\
│   ├── core\                    # Shared OS-neutral Rust core (session, privacy, safety, AI, MCP, voice, TTS, setup_profile)
│   ├── windows\                 # Windows native client (`freefall-windows`, `freefall-fixture`)
│   │   ├── src\win\             # WGC capture, UIA (`ax.rs`), `WinOcr`, WinMM audio, SAPI5 TTS, CredMan, input, hooks
│   │   ├── packaging\           # `build-msi.ps1`, `Freefall.wxs`, `freefall-brain.cmd`
│   │   └── tests\               # `e2e_windows.rs` (desktop E2E gated by `FREEFALL_WINDOWS_E2E=1`)
│   └── linux\                   # Linux client (`freefall-linux`)
├── docs\                        # Windows documentation & site assets
├── protocol\                    # Shared JSON protocol specification (`freefall-protocol.v1.json`)
└── tests\                       # Python pytest suites (security, server, providers, STT, MSI packaging)
```

---

## 2. Windows 11 Development Environment

Required tools (installed without modifying global system PATH when using isolated tooling):
1. **Python 3.13.x** (side-by-side in `.venv`, e.g. via Miniconda Python `3.13.13`, keeping any existing Python untouched):
   ```powershell
   & "C:\Users\<user>\miniconda3\python.exe" -m venv C:\dev\freefall\.venv
   ```
2. **Rust MSVC toolchain (`x86_64-pc-windows-msvc`):** `rustc` / `cargo` (`1.98.1` verified).
3. **Visual Studio 2022 C++ Build Tools + Windows 11 SDK** (MSVC compiler, linker, Win32/COM/WinRT SDK headers/libs).
4. **Recommended environment settings (260-char path safety & 8 GB RAM protection):**
   ```powershell
   $env:CARGO_TARGET_DIR = "C:\ft"
   $env:CARGO_BUILD_JOBS = "1"
   $env:PYTHONDONTWRITEBYTECODE = "1"
   ```

> Setting `CARGO_TARGET_DIR = "C:\ft"` avoids Windows `MAX_PATH` (`LNK1104`) linker failures on nested Cargo build scripts. Setting `CARGO_BUILD_JOBS = "1"` prevents OOM paging spikes on 8 GB RAM machines.

---

## 3. Build Commands

All Cargo commands run with `--locked` (`clients/Cargo.toml`):

```powershell
# Clippy check across workspace (must pass with zero warnings)
cargo clippy --manifest-path C:\dev\freefall\clients\Cargo.toml --locked --workspace --all-targets -- -D warnings

# Debug build (client + isolated fixture app)
cargo build --manifest-path C:\dev\freefall\clients\Cargo.toml --locked -p freefall-windows --bins

# Release binary (`C:\ft\release\freefall-windows.exe`)
cargo build --manifest-path C:\dev\freefall\clients\Cargo.toml --locked --release -p freefall-windows --bin freefall-windows
```

### Rebuilding the Per-User MSI (Stage 7.3 / 7.7)

Requires PowerShell 7 (`pwsh`), `.NET SDK 8.0+`, `WiX 5.0.2`, an Astral CPython `3.13.18` `install_only` archive with pinned SHA-256, and binary wheels:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass `
  -File C:\dev\freefall\clients\windows\packaging\build-msi.ps1 `
  -PythonUrl "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.13.18%2B20261215-x86_64-pc-windows-msvc-install_only.tar.gz" `
  -PythonSha256 "92289FA6F7D1A60D0F2D16518AF4E18061A6A2F9408876FF8B74A7C7E87C212B" `
  -Version "0.2.0" -WixVersion "5.0.2" `
  -PythonArchive "<path-to-cached-archive>" `
  -Wheelhouse "<path-to-wheelhouse>"
```

Outputs `clients\windows\packaging\out\Freefall-0.2.0-x64.msi` (unsigned).

---

## 4. Test Commands (Run Sequentially)

```powershell
# 1. Shared Rust core (114 tests: unit + brain_e2e + session_fake + spec)
cargo test --manifest-path C:\dev\freefall\clients\Cargo.toml --locked -p freefall-client-core -- --test-threads=1

# 2. Windows native library tests (89 tests: OCR, capture, ax, cred, tts, audio, launch, agent_cli, setup_wizard)
cargo test --manifest-path C:\dev\freefall\clients\Cargo.toml --locked -p freefall-windows --lib -- --test-threads=1

# 3. Gated live Windows desktop E2E (uses isolated freefall-fixture window)
$env:FREEFALL_WINDOWS_E2E = "1"
$env:FREEFALL_PYTHON = "C:\dev\freefall\.venv\Scripts\python.exe"
cargo test --manifest-path C:\dev\freefall\clients\Cargo.toml --locked -p freefall-windows --test e2e_windows -- --test-threads=1

# 4. Python security, AI, STT, and privacy tests
C:\dev\freefall\.venv\Scripts\python.exe -m pytest -q tests/test_stage3_security.py tests/test_task_interpreter.py tests/test_stt_bridge.py tests/test_redact.py tests/test_privacy.py tests/test_server.py tests/test_windows_policy.py

# 5. MSI packaging tests (clear CARGO_TARGET_DIR in test process so fixture path tests pass)
Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue
C:\dev\freefall\.venv\Scripts\python.exe -m pytest -q tests/test_msi_paths.py tests/test_msi_rustflags.py tests/test_msi_wix.py
```

---

## 5. Implementation & Verification Status Matrix (v0.2.0)

| Area | Current Status | Details |
|---|---|---|
| Core Rust engine, AI planner, tool orchestration, safety/privacy | **Implemented & Verified** | Verified via `freefall-client-core` (`114` passed), `clippy` (0 warnings), and `pytest` |
| Windows WGC capture, UIA, Private WinOcr masking, WinMM, SAPI5, DPAPI CredMan, REPL, Setup Wizard | **Implemented & Verified (Dev Host)** | Verified via `freefall-windows --lib` (`89` passed), live fixture runs, and Stage 7.6 benchmarks |
| Per-user MSI build, offline CPython 3.13.18 bundling, zero-path leak scan | **Implemented & Verified (Dev Host)** | `Freefall-0.2.0-x64.msi` built (`64,160,612` bytes, `SHA256=3C6FF423...D0237`) and verified via `test_msi_*` (`9` passed) |
| Clean Windows 11 VM install / functional / uninstall / reinstall (`Stage 7.7`) | **Blocked / Untested in Clean VM** | No clean Windows 11 VM or Sandbox is present on the Windows 11 Home dev host |
| Cloud AI (`openai` / `gemini`) & cloud STT | **Requires External Credentials & Network** | Tested offline with mocks and protocol checks; live cloud calls require user API keys |
| Persistent resident Python AI worker (`PERF-04`) | **Deferred** | Kept single-shot per call for strict secret/process isolation and low idle RAM on 8 GB hosts |
| Authenticode MSI / EXE signing | **Deferred / Unsigned** | No publisher code-signing certificate installed on dev host |
| Headless Windows CLI `drive` mode | **Disabled / Refused (`exit 2`)** | Refused deliberately in `setup_wizard.rs` and `agent_cli.rs` until consent UI is added |
