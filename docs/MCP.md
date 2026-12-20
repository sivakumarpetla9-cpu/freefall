# Freefall for Windows — MCP Integration Guide

Freefall v0.2.0 includes a hardened, zero-dependency stdio JSON-RPC 2.0 MCP client (`clients/core/src/mcp_client.rs`, protocol `"2024-11-05"`), allowing the Agent REPL to call tools exposed by explicitly approved external MCP servers.

> **Security Stance:** Freefall **never** auto-discovers MCP configs from CWD, `%USERPROFILE%`, or system folders, **never** trusts newly discovered tools by default, and **never** allows MCP tools to execute arbitrary desktop input or override native computer-use tool names.

---

## 1. Loading an Explicit MCP Configuration

Pass `--mcp-config PATH` when launching `freefall-windows agent`:

```powershell
freefall-windows agent --mcp-config C:\path\to\mcp.json --offline-planner
```

You can also validate and persist a non-secret `mcp_config_path` inside `%USERPROFILE%\.freefall\windows-setup.json` using `freefall-windows setup`.

Validation rules enforced fail-closed (`load_mcp_config_from_path`):
- File must exist as a **regular, non-symlink** file (`<= 64 KiB`).
- At most `8` servers per file, `32` tools per server, `16` CLI args per server.
- Executable path must be an **explicit absolute local path** (no relative command names, no UNC `\\server\share` paths, no symlinks/reparse points, no shell metacharacters, and no blocked shell/script stems such as `cmd`, `powershell`, `pwsh`, `wscript`, `cscript`, `mshta`, `.bat`, `.ps1`, `.vbs`, `.msi`).

---

## 2. Supported Configuration Schema

Example minimal approved MCP config (using an environment variable name rather than an inline secret):

```json
{
  "servers": [
    {
      "id": "docs",
      "executable": "C:\\Users\\example\\AppData\\Local\\Programs\\Freefall\\brain\\python\\python.exe",
      "args": ["C:\\mcp\\docs_server.py"],
      "env_vars": ["DOCS_API_TOKEN"],
      "env": {
        "DOCS_MODE": "readonly"
      },
      "approved": true,
      "default_permission": "deny_unlisted",
      "allowed_tools": ["search_docs", "get_page"],
      "read_only_tools": ["search_docs", "get_page"],
      "timeout_ms": 10000
    }
  ]
}
```

### Field Reference

| Field | Required | Rules & Limits |
|---|---|---|
| `id` | Yes | Unique server identifier (alphanumeric/`-`/`_`, up to 32 chars) |
| `executable` | Yes | Explicit absolute regular non-symlink binary path |
| `args` | No | Up to 16 arguments; control characters and shell injection markers rejected |
| `env_vars` | No | Names of host environment variables to resolve at connect time and wrap in `McpSecret` |
| `env` | No | Non-secret explicit child env map; any key containing `key`/`token`/`secret`/`password`/`auth`/`credential`/`bearer` or secret-like prefixes (`sk-`, `AIza`, `ghp_`, `github_pat_`, `Bearer `) is **rejected fail-closed** |
| `approved` | Yes | Must be `true`; `false` servers are refused |
| `default_permission` | No | `"deny_unlisted"` *(default)* or `"require_confirmation"` (blanket `"read_only"` is **rejected**) |
| `allowed_tools` | Yes* | Explicitly permitted tool names (`*` required unless using `"require_confirmation"`; cannot collide with any of the 9 native tools or other servers) |
| `read_only_tools` | No | Subset of `allowed_tools` allowed to run without confirmation and in `guide` mode |
| `timeout_ms` | No | Request timeout in milliseconds (`1..=60000`; default `10000`) |

---

## 3. Environment Isolation & Credential Protection

- **Clean Subprocess Env (`SEC-M1`):** `StdioMcpTransport::spawn` clears the parent environment (`cmd.env_clear()`) and passes only a small allowlist of non-secret Windows OS variables (`PATH`, `SystemRoot`, `WINDIR`, `TEMP`, `TMP`, `PATHEXT`, `ComSpec`, `USERPROFILE`, `ProgramFiles`, etc.) plus explicit server `env` / `env_vars` entries. Freefall session tokens and `OPENAI_API_KEY` / `GEMINI_API_KEY` are **not** inherited by MCP servers unless explicitly listed in that server's `env_vars`.
- **Zero-on-Drop Secrets:** `McpSecret` values are masked as `[REDACTED]` in logs/errors and overwritten with volatile zeroes on drop.
- **Native Tool Collision Protection:** An MCP tool whose name collides with any built-in tool (`read_screen`, `open_app`, `focus_window`, `find_element`, `click_element`, `type_text`, `press_key`, `search`, `verify_outcome`) is rejected.
- **Bounded Data & Injection Sanitization:** Tool schemas (`<= 8 KiB`), descriptions (`<= 240` chars, sanitized), and outputs (`<= 32 KiB` / `1,200` chars into AI prompt) are strictly fenced as untrusted data.

---

## 4. REPL MCP Lifecycle Commands

Inside `freefall-windows agent`:

| Command | Action |
|---|---|
| `/mcp help` | Print MCP command usage |
| `/mcp status` | Show configured servers, connected count, and active permitted tools |
| `/mcp list` | List configured server IDs and connection state |
| `/mcp connect [id]` | Start subprocess(es), execute `initialize` + `notifications/initialized`, discover/validate schemas (`tools/list`) |
| `/mcp disconnect [id]` | Terminate subprocess(es), reap child PID(s), and prune stale tools from registry |
| `/mcp tools` | List currently usable tools from connected servers along with permission level |

On `/quit`, `Ctrl+C`, or EOF, Freefall cleanly disconnects and terminates all connected MCP server subprocesses so no orphaned child processes remain.

---

## 5. Troubleshooting MCP Errors

- **`ServerNotApproved`:** Ensure `"approved": true` is explicitly present on each server entry.
- **`inline credential in env[...] rejected`:** Move the variable name into `"env_vars": ["MY_SECRET"]` and set `$env:MY_SECRET` in the launching shell instead of embedding credentials in JSON.
- **`blanket default_permission="read_only" is rejected`:** Keep `"default_permission": "deny_unlisted"` and list individual safe query tools in both `allowed_tools` and `read_only_tools`.
- **`executable must be an explicit absolute path`:** Replace bare `"python"` or relative scripts with an explicit absolute `.exe` path and pass the script path in `args`.
- **`required environment variable ... is not set`:** Define the variable listed in `env_vars` in PowerShell before launching `freefall-windows`.
