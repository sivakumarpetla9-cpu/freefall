# Freefall for Windows — Quick Start Guide

This guide shows how to launch `freefall-windows.exe`, use the Agent REPL and one-shot commands, inspect screen context safely, and cancel or exit at any time.

---

## 1. Launching Freefall

### Interactive Agent REPL (Recommended)

```powershell
freefall-windows agent
```

Or launch **Freefall Agent** from the Windows Start Menu.

If you have not run `freefall-windows setup` yet (or want to skip saved defaults):

```powershell
# Run safely offline without an AI key, observing only Notepad:
freefall-windows agent --offline-planner --mode guide --private notepad --no-setup
```

### One-Shot Agent Execution

```powershell
freefall-windows --agent --text "Read visible text" --offline-planner --mode guide --private notepad --no-setup
```

> **One-Shot Safety Rule:** Non-interactive one-shot mode (`--agent --text "..."`) runs without a confirmation prompt reader and **fails closed** if any step requires human approval (such as sensitive clicks/form submissions or unconfirmed OCR-only coordinate targets).

### Exact Agent CLI Synopsis (`freefall-windows agent --help`)

```text
usage: freefall-windows agent [--private APP] [--mode dry-run|background|guide]
       [--provider openai|gemini] [--model MODEL] [--endpoint URL] [--python PATH]
       [--offline-planner] [--mcp-config PATH] [--config-path PATH] [--no-setup]
       [--voice] [--mic-consent] [--cloud-consent]
       [--stt openai|gemini|whisper-local] [--stt-model MODEL] [--stt-endpoint URL] [--stt-lang CODE]
       [--confirm-transcript | --no-confirm-transcript]
       [--tts] [--tts-voice NAME] [--tts-rate 0.5..2.0] [--tts-volume 0..100] [--fake]
freefall-windows --agent --text "..." [same text options]
```

### Legacy WebSocket Client Mode (`freefall-windows --help`)

For connecting the client directly to a running `freefall serve` loopback WebSocket brain (`ws://127.0.0.1:8765/v1/session`):

```text
usage: --fake [--brain URL] [--text TEXT] [--mode dry-run|background|guide] [--private NAME] [--seconds N]
```

---

## 2. Interactive Agent REPL Commands

Inside `freefall> `:

| Command | Purpose |
|---|---|
| `<text>` | Interpret and run a natural-language task via the active planner and safety pipeline |
| `/read` | Capture a fresh frame and display sanitized UIA elements (`#N`) and Private OCR spans (`[OCR]`) |
| `/tools` | List the 9 built-in computer-use tools and their permission classes |
| `/target [APP \| clear]` | Show current capture target, bind to an app (`notepad`), or switch back to full screen (`clear`) |
| `/voice [sub]` | Push-to-talk controls (`start`, `stop`, `cancel`, `status`, `consent on\|off`); see [Voice](VOICE.md) |
| `/mcp [sub]` | MCP server lifecycle (`help`, `status`, `list`, `connect [id]`, `disconnect [id]`, `tools`); see [MCP](MCP.md) |
| `/tts [sub]` | Speech output controls (`on`, `off`, `stop`, `status`) |
| `/setup [sub]` | Launch setup wizard inside REPL (supports `--check` and `--reset`) |
| `/help` | Show command summary |
| `/quit` | Purge TTS, release any held inputs, disconnect MCP servers, and exit cleanly |

---

## 3. Execution Modes & Safety Boundaries

- **`dry-run` (default):** Plans steps, validates UIA/OCR grounding, and reports actions without posting OS input.
- **`guide`:** Read-only screen observation and verification (`ReadScreen`, `/read`, `find_element`, read-only MCP queries). Refuses mutating input (`click`, `type`, `open_app`, etc.).
- **`background` (Private target bound via `--private APP`):** Acts only on the bound process instance via UI Automation (`Invoke`, `Toggle`, `Value.SetValue`, `SetFocus`) and targeted Win32 messages without moving the user's physical mouse cursor. Refuses full-screen acting without a bound target.
- **`drive` (Blocked on Windows CLI):** Physical `SendInput` drive mode is **refused** by both `freefall-windows setup` and `freefall-windows agent` (`exit 2`).

---

## 4. Screen Reading & Safe Computer-Use Examples

1. **Inspect what Freefall sees first (Private mode):**
   ```text
   freefall> /target notepad
   freefall> /read
   [Screen] frame=1 uia=4 ocr_spans=3
   [Summary] #1 field "Text Editor"; [OCR] "Untitled - Notepad" @(112, 24)
   ```
   - `#N` references come strictly from target-owned UI Automation elements.
   - `[OCR]` spans are supplementary visual observations only—they **never** receive `#N` action IDs and password fields are masked black before OCR runs.

2. **Safe Read-Only Query:**
   ```text
   freefall> Read visible text
   ```

3. **Targeted Background Interaction (requires `--mode background --private ...`):**
   ```powershell
   freefall-windows agent --offline-planner --mode background --private notepad
   ```
   ```text
   freefall> Type hello world into Text Editor
   ```
   Or with an AI provider (`OPENAI_API_KEY` or `GEMINI_API_KEY` set in environment or Windows Credential Manager):
   ```powershell
   freefall-windows agent --provider openai --private notepad --mode background
   ```

4. **Built-in Native Tools (`/tools`):**
   `read_screen`, `open_app`, `focus_window`, `find_element`, `click_element`, `type_text`, `press_key`, `search`, `verify_outcome`. Unknown tools or shell command requests (`powershell`, `cmd`, `bash`, etc.) are rejected fail-closed.

---

## 5. Confirmation, Cancellation & Exit

- **Interactive Confirmations:** Risky or irreversible steps (deleting, sending/submitting, payment terms, elevated/destructive shortcuts, or OCR-grounded coordinates without a UIA element) pause and prompt `Confirm ...? [y/N]:`. Answering anything other than `y` / `yes` aborts the action safely.
- **Ambiguity Handling:** If multiple elements match your description, Freefall stops and asks for clarification instead of guessing.
- **Immediate Cancellation:**
  - Press **Esc twice within 1 second** anywhere in non-elevated Windows sessions to trigger the low-level input hook emergency stop, cancelling active batches and releasing held inputs. *(Note: Windows UIPI blocks low-level hooks from seeing `Esc` when an elevated Administrator window has foreground focus.)*
  - Press **Ctrl+C** in the console to cancel pending AI/STT/orchestration steps and purge active TTS speech.
  - Type `/quit` or press EOF (`Ctrl+Z` + Enter on Windows) to disconnect MCP servers, stop TTS, release input, and exit cleanly.
