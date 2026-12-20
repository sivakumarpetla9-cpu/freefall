# Freefall for Windows — Security Architecture & Boundaries

Freefall can observe windows and automate UI actions. On Windows v0.2.0, defense-in-depth protections are enforced across capture, authentication, credentials, AI planning, voice, and MCP execution.

See also the root cross-platform policy in [../SECURITY.md](../SECURITY.md).

---

## 1. Session, Transport & Authentication Controls

- **Local Agent Execution (`LocalTransport`):** Interactive REPL and `--agent --text` workflows run in-process without opening an unauthenticated WebSocket listener or encoding unneeded wire JPEG streams.
- **WebSocket Brain Security (Legacy `--brain` / `freefall serve`):**
  - Loopback-only binding (`127.0.0.1`).
  - Per-launch cryptographically random bearer authentication token, Origin/Host header checks, and timestamp + nonce anti-replay protection.
  - Mode, consent, and confirmation requirements are enforced server-side and client-side (`SafetyGate`)—the brain never trusts client-supplied bypass flags.

---

## 2. Capture Isolation, `FrameGuard` & Private OCR Masking

- **Default Scope (`dry-run` / `FullScreen`):** Captures display 1 without posting input.
- **Private Mode (`--private APP`):**
  - Binds strictly to `(pid, start_time)` (`TargetBinding`) via `OpenProcess` + `GetProcessTimes`.
  - `WinCapture` composites only target-owned top-level windows over opaque black.
  - `FrameGuard` verifies ownership before and after every frame and permanently trips capture if ownership changes or the PID is reused.
- **Strict Password Masking Before OCR (`PERF-02` / Stage 5.1b):**
  - Before `Windows.Media.Ocr` ever runs, `WinAx::password_rects_strict` walks target-owned UI Automation elements and fails closed on missing targets, ownership mismatch, depth/node caps, or timeouts (defaulting unknown `IsPassword` checks to masked).
  - Password bounding boxes are painted solid black on a **single-use raw BGRA copy** (`take_last_bgra`, cleared immediately after capture or failure) without modifying the UIA tree or leaving raw buffers cached between turns.
  - Full-screen mode **never** runs OCR (`attach_private_ocr` / `attach_private_ocr_shared` require Private target binding).
- **Non-Actionable OCR Separation (`ScreenState`):** UI Automation elements (`#1..#N`) remain the primary action index; `[OCR]` observations never receive `#N` IDs and OCR coordinate actions require explicit confirmation and target verification.

---

## 3. Input Safety, Modes & Kill Switch

- **Headless CLI Mode Limits:** `drive` mode is blocked in both `freefall-windows setup` and `freefall-windows agent` (`exit 2`). Only `dry-run`, `guide`, and target-bound `background` are enabled.
- **Safe Application Launcher (`SEC-M3`):** `win::launch` restricts executable searches to non-user-writable OS/Program Files directories (excluding `%LOCALAPPDATA%\Programs`), rejects symlinks/metacharacters/blocked shell interpreters, and strips parent provider/session credentials (`cmd.env_clear()`, `SEC-M1`).
- **Kill Switch (`Esc` twice & `Ctrl+C`):** `WH_KEYBOARD_LL` / `WH_MOUSE_LL` monitor thread detects `Esc` twice within 1 second (`MONITOR` failure stops fail-closed), releasing held keys and aborting queued steps.

---

## 4. Credential & Local Storage Protection

- **No Secrets in Config JSON or CLI Args:**
  - `--api-key`, `--key`, and `--token` CLI flags are refused (`exit 2`).
  - `%USERPROFILE%\.freefall\windows-setup.json` uses `#[serde(deny_unknown_fields)]`, rejecting injected secret fields.
- **Per-User Windows Credential Manager (`WinCredStore`):** Optional saved keys are encrypted per-user by Windows DPAPI (`CRED_TYPE_GENERIC` under `freefall/windows/<provider>`) without administrator privileges.
- **Volatile Memory Zeroing (`SEC-L1`):** `ApiKey`, `McpSecret`, `WinCredStore` read buffers, and `RecordedAudio::pcm16_le` overwrite heap buffers with `ptr::write_volatile` on drop.
- **Error & TTS Scrubbing:** `scrub_credentials` strips bearer tokens and known key prefixes/values from logs, error messages, and spoken TTS strings.
- **Windows Config ACL Hardening (`SEC-L2`):** `freefall.server.socket_path()` rejects symlinked `~/.freefall` and removes broad ACEs (`Everyone`, `Authenticated Users`, `BUILTIN\Users`) on Windows via `icacls`.

---

## 5. AI Prompt-Injection & Tool Orchestration Hardening

- **Sanitization & Fencing:** Untrusted screen summaries, OCR text, UIA labels, and MCP tool descriptions/results strip control characters, zero-width Unicode chars, and prompt-injection delimiters (`<|im_start|>`, `<system>`, `[INST]`, etc.).
- **Closed Tool Registry & Bounds:**
  - Only the 9 approved native tools plus explicitly `approved: true` non-colliding MCP tools can be called.
  - Shell-execution actions (`shell`, `cmd`, `powershell`, `bash`, etc.) are rejected regardless of model output.
  - Orchestration caps: max **3** reasoning rounds, max **8** tool calls per cycle, bounded context (`1,600` chars screen / `1,200` chars tool output), single-shot process-isolated Python `task_interpreter` per call (`PERF-04` intentionally deferred to avoid persistent resident credentials), and duplicate-mutation prevention.
- **Mandatory Confirmations:** Destructive/irreversible actions, sensitive clicks/typing/submissions, and OCR coordinate actions require interactive `[y/N]` approval (`--agent --text` fails closed).

---

## 6. Known Limitations & Residual Risks

1. **Unsigned Release Artifacts:** `Freefall-0.2.0-x64.msi` and `freefall-windows.exe` are currently **not Authenticode-signed**.
2. **Windows UIPI Hook Boundary:** Low-level Windows hooks running non-elevated cannot observe `Esc` key presses while an elevated (Administrator) window holds foreground focus.
3. **External Cloud Model Data Disclosure:** Unless `--offline-planner` (and `--stt whisper-local`) are used, task instructions, sanitized screen summaries/UIA labels (excluding password fields), and audio (if cloud STT is consented) are transmitted over HTTPS to your configured AI/STT provider.
4. **Clean-Environment Validation Pending:** Stage 7.7 clean Windows 11 VM install/functional/lifecycle testing remains blocked pending an external clean Windows 11 environment.
