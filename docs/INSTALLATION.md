# Freefall for Windows — Installation Guide (v0.2.0)

This guide covers installing, configuring, and uninstalling Freefall on Windows 11 x64 using the per-user MSI installer (`Freefall-0.2.0-x64.msi`).

> **Important Status Note:** The MSI installer and `freefall-windows.exe` are currently **unsigned**. Stage 7.7 clean-machine installation validation is currently **blocked pending an external clean Windows 11 x64 test environment** (the development host runs Windows 11 Home Single Language without Hyper-V or Windows Sandbox). MSI builds, metadata inspection, offline CPython bundling, and packaging tests passed on the development host; Stage 7.3/7.5R MSI lifecycle tests ran on the developer host prior to Stage 7.6 optimizations.

---

## 1. Windows x64 Requirements

- **Operating System:** Windows 11 x64 (Windows 10 build 1903+ required for `Windows.Graphics.Capture`).
- **RAM:** 8 GB physical RAM supported (built and profiled on an 8 GB host; REPL baseline uses ~42 MB WS in local mode).
- **Privileges:** **Standard non-administrator user account**. Per-user installation does not require UAC elevation.
- **Built-in OS Capabilities Used:**
  - `Windows.Graphics.Capture` & Direct3D 11 (`d3d11`)
  - Windows UI Automation (`IUIAutomation`)
  - `Windows.Media.Ocr` (requires an installed Windows OCR language pack such as `en-US` or `en-GB`)
  - Windows Credential Manager (`advapi32.dll` per-user DPAPI generic credentials)
  - Windows Multimedia (`winmm.dll`) for push-to-talk microphone input (optional; text workflows work without a microphone)
  - Microsoft Speech API (`SAPI5`) for native Text-to-Speech (optional)

No global Python installation or Rust toolchain is required for end users—the MSI bundles a standalone CPython 3.13.18 runtime.

---

## 2. Per-User MSI Installation

Freefall uses **per-user** installation (`Scope="perUser"`, `ALLUSERS` unset). It **never** installs system-wide into `C:\Program Files` and **never** modifies `HKLM\Software\Freefall` or the machine-wide system `PATH`.

### Verified Artifact Metadata (Stage 7.6 / v0.2.0 Build)

- **File:** `Freefall-0.2.0-x64.msi`
- **Architecture:** `x64` (`Template = x64;0`)
- **Version:** `0.2.0` (`ProductName = Freefall`, `Manufacturer = Freefall`)
- **Size:** `64,160,612` bytes
- **SHA-256:** `3C6FF4235F4FAF80563BA33CB5999AE732A73DEF3A6ED05135FD72CF353D0237`
- **UpgradeCode:** `{8CE23E8A-4ACA-422D-93C7-FC73103F1D20}`
- **ProductCode (current build):** `{FA1E0869-FA83-4532-869A-39B7C2B570B8}`

### Verify Checksum & Install

In PowerShell:

```powershell
Get-FileHash .\Freefall-0.2.0-x64.msi -Algorithm SHA256
msiexec /i .\Freefall-0.2.0-x64.msi
```

Or for unattended per-user installation:

```powershell
msiexec /i .\Freefall-0.2.0-x64.msi /qn /norestart
```

### Unsigned MSI Warning (Windows SmartScreen)

Because `Freefall-0.2.0-x64.msi` is currently **not Authenticode-signed**, Windows Defender SmartScreen will show **"Windows protected your PC"** / **"Unknown publisher"** when launching the MSI interactively:

1. Verify the SHA-256 checksum matches the release checksum before running.
2. Click **More info** -> **Run anyway** if you choose to proceed.

---

## 3. Installed Layout & Bundled Python Runtime

Per-user installation places files under `%LOCALAPPDATA%\Programs\Freefall\`:

```text
%LOCALAPPDATA%\Programs\Freefall\
├── bin\
│   └── freefall-windows.exe      # Native Windows Rust client & Agent CLI
├── brain\
│   └── python\                   # Bundled standalone CPython 3.13.18 (install_only)
│       ├── python.exe            # + precompiled bytecode & 35 pinned wheel dependencies
│       └── Lib\site-packages\    # freefall 0.2.0 + pydantic, httpx, cryptography, mcp, etc.
├── freefall-brain.cmd            # Loopback brain helper launcher
└── LICENSE.txt
```

Additional per-user entries added by the installer:
- **User PATH (`HKCU\Environment\Path`):** Appends `%LOCALAPPDATA%\Programs\Freefall\bin` (`System="no"`, `Permanent="no"`).
- **Start Menu Shortcut:** `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Freefall\Freefall Agent.lnk` (launches `bin\freefall-windows.exe agent`).
- **Registry Key:** `HKCU\Software\Freefall` (`Installed`, `PathAdded`, `StartMenu`).

When `freefall-windows.exe` runs from `bin\freefall-windows.exe`, it automatically locates the sibling bundled interpreter at `..\brain\python\python.exe` (unless overridden via `--python PATH` or `FREEFALL_PYTHON`). See [Configuration](CONFIGURATION.md#3-python-runtime-selection).

---

## 4. First-Run Setup

Open a new PowerShell or Command Prompt window (so the updated user `PATH` is loaded) and run:

```powershell
freefall-windows setup
```

The interactive wizard:
1. Validates Windows capture, UI Automation, `Windows.Media.Ocr`, bundled Python (`freefall.providers.task_interpreter`, `freefall.audio.stt_bridge`), microphone devices, and SAPI5 voices.
2. Lets you select default safe execution mode (`dry-run`, `guide`, or `background`; `drive` is blocked), offline deterministic planner vs OpenAI/Gemini cloud planner, optional per-user Windows Credential Manager storage, voice/STT/TTS consents, and optional explicit MCP config path validation.
3. Saves non-secret defaults to `%USERPROFILE%\.freefall\windows-setup.json`.

To run a non-interactive check only:

```powershell
freefall-windows setup --non-interactive
```

Exact CLI flags (`freefall-windows setup --help`):

```text
usage: freefall-windows setup [--non-interactive | --check] [--reset] [--config-path PATH] [--python PATH] [--fake]
```

---

## 5. Uninstallation

Uninstall per-user via Windows **Installed apps** (**Settings > Apps > Installed apps > Freefall**) or PowerShell:

```powershell
msiexec /x {FA1E0869-FA83-4532-869A-39B7C2B570B8}
```

Uninstalling removes `%LOCALAPPDATA%\Programs\Freefall`, the Start Menu `Freefall` shortcut/folder, `HKCU\Software\Freefall`, and the `%LOCALAPPDATA%\Programs\Freefall\bin` user `PATH` entry.

Your configuration directory (`%USERPROFILE%\.freefall\windows-setup.json`) and any credentials stored in Windows Credential Manager (`freefall/windows/*`) are **preserved** on uninstall. To remove those before uninstalling, run:

```powershell
freefall-windows setup --reset
```
