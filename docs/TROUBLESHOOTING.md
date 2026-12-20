# Freefall for Windows — Troubleshooting Guide

---

## 1. Installation & MSI Issues

### SmartScreen displays "Windows protected your PC"
`Freefall-0.2.0-x64.msi` (`v0.2.0`) is currently **unsigned**. Verify the SHA-256 hash matches `3C6FF4235F4FAF80563BA33CB5999AE732A73DEF3A6ED05135FD72CF353D0237`, then select **More info > Run anyway**.

### `freefall-windows` is not recognized after installing the MSI
Open a **new** PowerShell or Command Prompt window so Windows reloads `HKCU\Environment\Path` (`%LOCALAPPDATA%\Programs\Freefall\bin`), or invoke directly:

```powershell
& "$env:LOCALAPPDATA\Programs\Freefall\bin\freefall-windows.exe" setup
```

---

## 2. Python Runtime Errors

### `no usable Python interpreter found`
Check Freefall's deterministic lookup order:
1. `--python PATH`
2. `FREEFALL_PYTHON` environment variable
3. Bundled MSI interpreter (`..\brain\python\python.exe`)
4. Workspace `.venv\Scripts\python.exe`

If running a standalone build outside `%LOCALAPPDATA%\Programs\Freefall\bin` (for example from `C:\ft\release`), either launch from the MSI install, pass `--python`, or set `FREEFALL_PYTHON` to a CPython 3.13 interpreter with `freefall` installed.

### `python environment check timed out after 10.0s`
Antivirus scanning or heavy disk/RAM load can delay initial CPython imports beyond 10 seconds on an 8 GB host. Free memory and rerun `freefall-windows setup --non-interactive`.

---

## 3. AI Provider Errors

- **`MissingApiKey`:** Set `$env:OPENAI_API_KEY` or `$env:GEMINI_API_KEY` (`GOOGLE_API_KEY`), store a key in Windows Credential Manager via `freefall-windows setup`, or use `--offline-planner`.
- **`refusing non-HTTPS remote AI endpoint`:** Custom `--endpoint` URLs must use `https://` for remote hosts; plain HTTP is permitted only on `127.0.0.1`.
- **Credential rejected in CLI args:** Never pass `--api-key`, `--key`, or `--token` on the command line (rejected with `exit 2`). Use env vars or Windows Credential Manager.

---

## 4. Screen Capture, OCR & UI Automation Failures

- **OCR unavailable / 0 spans on `/read`:**
  - Verify `FullScreen` mode is not active—OCR runs **only** when a target app is bound (`--private APP` or `/target APP`).
  - Verify a Windows OCR language pack (such as `en-US` or `en-GB`) is installed in **Windows Settings > Time & language > Language & region**.
- **Minimized or exited target (`no visible target window` / `the target app exited`):** Restore the target window from the taskbar or rebind with `/target APP`. `WinCapture` fails closed for minimized or closed windows.
- **`Esc` twice does not stop while another window is focused:** If the foreground window is running **As Administrator**, Windows UIPI blocks non-elevated hooks from receiving keystrokes. Click a normal non-elevated window and press `Esc` twice, or press `Ctrl+C` in Freefall's terminal.
- **Target moved across monitors:** Private sessions bind to the monitor hosting the majority of the target window at bind time; run `/target <app>` to rebind if you drag the app to another monitor.

---

## 5. Voice & TTS Issues

- See [Voice & Speech Guide — Troubleshooting](VOICE.md#6-troubleshooting-voice-issues) for `microphone access consent is required`, `WinMM`, `cloud_consent`, strict `whisper-local` `127.0.0.1` endpoint rules, and SAPI5 output checks.

---

## 6. MCP Connection Errors

- See [MCP Integration Guide — Troubleshooting](MCP.md#5-troubleshooting-mcp-errors) for `ServerNotApproved`, relative/UNC executable errors, inline secret rejection (`env` vs `env_vars`), and timeout disconnects.

---

## 7. Developer / Build & 8 GB RAM Tips

- **`LNK1104` / Windows 260-char path errors during Cargo builds:** Set `$env:CARGO_TARGET_DIR = "C:\ft"`.
- **`test_msi_paths.py` fails when `CARGO_TARGET_DIR` is set:** `build-msi.ps1` uses `$env:CARGO_TARGET_DIR` when defined, overriding the test fixture path. Clear `Env:CARGO_TARGET_DIR` for that process before running `pytest tests/test_msi_paths.py`.
- **High memory pressure on 8 GB hosts:** Keep `$env:CARGO_BUILD_JOBS = "1"` and run Cargo/pytest suites sequentially with `--test-threads=1`.
