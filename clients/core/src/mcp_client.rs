//! Stage 6.4 MCP (Model Context Protocol) Client Integration (Fast MVP).
//!
//! Provides a lightweight, zero-extra-dependency MCP client over stdio
//! JSON-RPC 2.0 (plus a deterministic [`McpTransport`] trait for offline tests):
//! - Explicit server allowlisting (`approved: true`) with strict executable/arg
//!   validation and redacted secret env-var handling (`McpSecret`).
//! - Bounded handshake (`initialize` -> `notifications/initialized`) and tool
//!   discovery (`tools/list`) with strict JSON-Schema validation, duplicate/native
//!   name-collision blocking, tool-count caps, and explicit permission gates.
//! - Never executes arbitrary desktop actions, never automatically trusts newly
//!   discovered tools, and treats all MCP descriptions and outputs as untrusted
//!   data.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::ai_provider::scrub_credentials;
use crate::task_planner::sanitize_untrusted_text;
use crate::tool_orchestrator::ApprovedTool;

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const MAX_MCP_SERVERS: usize = 8;
pub const MAX_MCP_TOOLS_PER_SERVER: usize = 32;
pub const MAX_MCP_SCHEMA_BYTES: usize = 8 * 1024;
pub const MAX_MCP_RESPONSE_BYTES: usize = 32 * 1024;
pub const MAX_MCP_CONFIG_BYTES: usize = 64 * 1024;
pub const MAX_MCP_TOOL_DESC_CHARS: usize = 240;
pub const MAX_MCP_SERVER_ARGS: usize = 16;
pub const MAX_MCP_STRING_ARG_CHARS: usize = 512;
pub const DEFAULT_MCP_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_MCP_TIMEOUT: Duration = Duration::from_secs(60);

const FORBIDDEN_EXE_CHARS: [char; 16] = [
    '&', '|', ';', '<', '>', '^', '%', '$', '`', '"', '\'', '(', ')', '{', '}', '*',
];
const BLOCKED_SHELL_STEMS: [&str; 16] = [
    "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin",
    "msiexec", "reg", "schtasks", "bash", "sh", "wmic",
];
const BLOCKED_SCRIPT_EXTS: [&str; 12] = [
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".msi", ".reg",
];

/// Secret env value passed only into approved MCP child environment maps and
/// always redacted in `Debug` / `Display` / errors.
#[derive(Clone, PartialEq, Eq)]
pub struct McpSecret(String);

impl McpSecret {
    pub fn new(raw: impl Into<String>) -> Result<Self, McpError> {
        let s = raw.into();
        if s.trim().is_empty() || s.chars().any(char::is_control) {
            return Err(McpError::InvalidConfig(
                "MCP credential cannot be empty or contain control characters".into(),
            ));
        }
        Ok(McpSecret(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for McpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("McpSecret([REDACTED])")
    }
}

impl fmt::Display for McpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for McpSecret {
    fn drop(&mut self) {
        // SAFETY: zeroing with NUL bytes keeps valid UTF-8 before String drops.
        unsafe { crate::ai_provider::volatile_zero_bytes(self.0.as_bytes_mut()) };
    }
}

/// Permission stance for tools discovered on an approved MCP server.
/// Newly discovered tools are NEVER automatically trusted by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum McpToolPermission {
    /// Reject calls unless the tool name is listed in `allowed_tools`.
    #[default]
    DenyUnlisted,
    /// Allow listed or discovered tools only after explicit user confirmation (`ConfirmPolicy::Approve && confirmed`).
    RequireConfirmation,
    /// Read-only external query permitted in acting and Guide modes when explicitly approved.
    ReadOnly,
}

/// Explicitly approved MCP server configuration (stdio transport MVP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServerConfig {
    pub id: String,
    pub executable: String,
    pub args: Vec<String>,
    pub env: Vec<(String, McpSecret)>,
    pub approved: bool,
    pub allowed_tools: HashSet<String>,
    pub read_only_tools: HashSet<String>,
    pub default_permission: McpToolPermission,
    pub timeout: Duration,
}

impl McpServerConfig {
    pub fn new(id: impl Into<String>, executable: impl Into<String>) -> Self {
        McpServerConfig {
            id: id.into(),
            executable: executable.into(),
            args: Vec::new(),
            env: Vec::new(),
            approved: false,
            allowed_tools: HashSet::new(),
            read_only_tools: HashSet::new(),
            default_permission: McpToolPermission::DenyUnlisted,
            timeout: DEFAULT_MCP_TIMEOUT,
        }
    }

    pub fn validate(&self) -> Result<(), McpError> {
        if !self.approved {
            return Err(McpError::ServerNotApproved(self.id.clone()));
        }
        if !is_valid_ident(&self.id, 32) {
            return Err(McpError::InvalidConfig(format!(
                "invalid MCP server id {:?}: use 1..=32 [a-z0-9_-]",
                self.id
            )));
        }
        let exe = self.executable.trim();
        if exe.is_empty() || exe.len() > 260 || exe.chars().any(|c| c.is_control() || FORBIDDEN_EXE_CHARS.contains(&c)) {
            return Err(McpError::InvalidConfig("invalid MCP server executable".into()));
        }
        if exe.contains("..") || exe.contains("http://") || exe.contains("https://") {
            return Err(McpError::InvalidConfig(
                "MCP server executable cannot contain URLs or '..' traversal".into(),
            ));
        }
        if exe.starts_with("\\\\") || exe.starts_with("//") || !is_explicit_absolute_path(exe) {
            return Err(McpError::InvalidConfig(
                "MCP server executable must be an explicit local absolute path".into(),
            ));
        }
        let file_name = exe.rsplit(['\\', '/']).next().unwrap_or(exe).to_ascii_lowercase();
        if BLOCKED_SCRIPT_EXTS.iter().any(|ext| file_name.ends_with(ext)) {
            return Err(McpError::InvalidConfig(
                "shell/script extensions are prohibited for MCP servers".into(),
            ));
        }
        let stem = file_name.strip_suffix(".exe").unwrap_or(&file_name);
        if stem.is_empty() || BLOCKED_SHELL_STEMS.contains(&stem) {
            return Err(McpError::InvalidConfig(
                "arbitrary shell or script hosts cannot be configured as MCP servers".into(),
            ));
        }
        if self.args.len() > MAX_MCP_SERVER_ARGS {
            return Err(McpError::InvalidConfig(format!(
                "MCP server args exceed maximum of {MAX_MCP_SERVER_ARGS}"
            )));
        }
        for arg in &self.args {
            if arg.chars().any(|c| c.is_control() || FORBIDDEN_EXE_CHARS.contains(&c)) {
                return Err(McpError::InvalidConfig(
                    "MCP server arg contains control characters or shell metacharacters".into(),
                ));
            }
            let low = arg.to_ascii_lowercase();
            if low.contains("api_key=")
                || low.contains("api-key=")
                || low.contains("token=")
                || low.contains("password=")
                || arg.contains("sk-")
                || arg.contains("AIza")
            {
                return Err(McpError::InvalidConfig(
                    "credentials must use env variables, never CLI arguments".into(),
                ));
            }
        }
        for (k, _) in &self.env {
            if k.trim().is_empty() || k.contains('=') || k.chars().any(char::is_control) {
                return Err(McpError::InvalidConfig(format!("invalid MCP env var name {k:?}")));
            }
        }
        if self.timeout.is_zero() || self.timeout > MAX_MCP_TIMEOUT {
            return Err(McpError::InvalidConfig(
                "MCP server timeout must be between 1ms and 60s".into(),
            ));
        }
        Ok(())
    }
}

fn is_explicit_absolute_path(exe: &str) -> bool {
    if Path::new(exe).is_absolute() {
        return true;
    }
    let bytes = exe.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn is_valid_ident(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn is_valid_mcp_tool_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpError {
    ServerNotApproved(String),
    InvalidConfig(String),
    Transport(String),
    Timeout(String),
    Disconnected(String),
    OversizedResponse(String),
    InvalidResponse(String),
    InvalidSchema(String),
    DuplicateToolName(String),
    ToolNameCollision(String),
    PermissionDenied(String),
    ExecutionFailed(String),
}

impl fmt::Display for McpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            McpError::ServerNotApproved(id) => write!(f, "MCP server {id:?} is not approved"),
            McpError::InvalidConfig(why) => write!(f, "invalid MCP config: {why}"),
            McpError::Transport(why) => write!(f, "MCP transport error: {why}"),
            McpError::Timeout(why) => write!(f, "MCP timeout: {why}"),
            McpError::Disconnected(why) => write!(f, "MCP server disconnected: {why}"),
            McpError::OversizedResponse(why) => write!(f, "MCP oversized response: {why}"),
            McpError::InvalidResponse(why) => write!(f, "invalid MCP response: {why}"),
            McpError::InvalidSchema(why) => write!(f, "invalid MCP tool schema: {why}"),
            McpError::DuplicateToolName(name) => write!(f, "duplicate MCP tool name {name:?}"),
            McpError::ToolNameCollision(name) => write!(f, "MCP tool name {name:?} collides with native Freefall tool"),
            McpError::PermissionDenied(why) => write!(f, "MCP permission denied: {why}"),
            McpError::ExecutionFailed(why) => write!(f, "MCP tool failed: {why}"),
        }
    }
}

/// Synchronous JSON-RPC 2.0 line transport used for MCP stdio servers and offline tests.
pub trait McpTransport {
    fn request(&mut self, json_line: &str, timeout: Duration) -> Result<String, McpError>;
    fn notify(&mut self, json_line: &str) -> Result<(), McpError>;
    fn close(&mut self) {}
}

/// Bounded newline-delimited JSON-RPC 2.0 stdio transport for approved local MCP servers.
pub struct StdioMcpTransport {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<Result<String, McpError>>,
    secrets: Vec<String>,
}

/// Non-secret OS runtime environment variable names allowed through to isolated
/// child processes (`StdioMcpTransport` and Windows app launching). All ambient
/// API keys, session tokens, proxy URLs, and arbitrary secrets are stripped.
#[cfg(windows)]
const SAFE_CHILD_ENV_KEYS: &[&str] = &[
    "PATH",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "OS",
    "TEMP",
    "TMP",
    "LOCALAPPDATA",
    "APPDATA",
    "USERPROFILE",
    "HOME",
    "HOMEDRIVE",
    "HOMEPATH",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "PROGRAMDATA",
    "USERNAME",
    "USERDOMAIN",
    "COMPUTERNAME",
    "SESSIONNAME",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "LANG",
    "LC_ALL",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
    "NO_COLOR",
];

#[cfg(not(windows))]
const SAFE_CHILD_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "TERM",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
    "NO_COLOR",
];

fn is_safe_child_env_key(key: &str) -> bool {
    SAFE_CHILD_ENV_KEYS.iter().any(|allowed| key.eq_ignore_ascii_case(allowed))
}

/// Filter parent environment variables down to a minimal non-secret OS runtime
/// allowlist plus explicit per-child `(key, McpSecret)` overrides.
pub fn isolated_child_env_entries(
    parent_vars: impl IntoIterator<Item = (String, String)>,
    extra_env: &[(String, McpSecret)],
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = parent_vars
        .into_iter()
        .filter(|(k, _)| is_safe_child_env_key(k))
        .collect();
    for (k, v) in extra_env {
        out.retain(|(existing, _)| !existing.eq_ignore_ascii_case(k));
        out.push((k.clone(), v.as_str().to_string()));
    }
    out
}

/// Clear inherited environment variables on `cmd` and apply only the minimal OS
/// runtime allowlist plus explicit `extra_env` entries (`SEC-M1`).
pub fn apply_isolated_env(cmd: &mut Command, extra_env: &[(String, McpSecret)]) {
    cmd.env_clear();
    for (k, v) in isolated_child_env_entries(std::env::vars(), extra_env) {
        cmd.env(k, v);
    }
}

impl StdioMcpTransport {
    pub fn spawn(cfg: &McpServerConfig) -> Result<Self, McpError> {
        cfg.validate()?;
        let exe = cfg.executable.trim();
        let exe_meta = fs::symlink_metadata(exe)
            .map_err(|e| McpError::InvalidConfig(format!("MCP server executable not accessible: {e}")))?;
        if exe_meta.file_type().is_symlink() || !exe_meta.is_file() {
            return Err(McpError::InvalidConfig(
                "MCP server executable must be a regular non-symlink file".into(),
            ));
        }
        let secrets: Vec<String> = cfg.env.iter().map(|(_, v)| v.as_str().to_string()).collect();

        let mut cmd = Command::new(exe);
        apply_isolated_env(&mut cmd, &cfg.env);
        cmd.args(&cfg.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = cmd
            .spawn()
            .map_err(|e| McpError::Transport(scrub_secret_list(&format!("spawn failed: {e}"), &secrets)))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| McpError::Transport("failed to open MCP child stdin".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| McpError::Transport("failed to open MCP child stdout".into()))?;

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                // Read chunked to prevent unbounded memory growth if a server emits huge lines.
                let mut limited = (&mut reader).take((MAX_MCP_RESPONSE_BYTES + 2) as u64);
                match limited.read_line(&mut line) {
                    Ok(0) => {
                        let _ = tx.send(Err(McpError::Disconnected("MCP server closed stdout".into())));
                        break;
                    }
                    Ok(_) => {
                        if line.len() > MAX_MCP_RESPONSE_BYTES {
                            let _ = tx.send(Err(McpError::OversizedResponse(format!(
                                "MCP line exceeded {MAX_MCP_RESPONSE_BYTES} bytes"
                            ))));
                            break;
                        }
                        if tx.send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(McpError::Transport(e.to_string())));
                        break;
                    }
                }
            }
        });

        Ok(StdioMcpTransport {
            child,
            stdin: Some(stdin),
            rx,
            secrets,
        })
    }
}

use std::io::Read;

impl Drop for StdioMcpTransport {
    fn drop(&mut self) {
        self.close();
    }
}

impl McpTransport for StdioMcpTransport {
    fn notify(&mut self, json_line: &str) -> Result<(), McpError> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(McpError::Disconnected("MCP stdin closed".into()));
        };
        stdin
            .write_all(json_line.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .and_then(|_| stdin.flush())
            .map_err(|e| McpError::Disconnected(scrub_secret_list(&e.to_string(), &self.secrets)))
    }

    fn request(&mut self, json_line: &str, timeout: Duration) -> Result<String, McpError> {
        self.notify(json_line)?;
        match self.rx.recv_timeout(timeout) {
            Ok(Ok(line)) => Ok(line),
            Ok(Err(e)) => {
                self.close();
                Err(e)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.close();
                Err(McpError::Timeout(format!(
                    "MCP server timed out after {:.1}s",
                    timeout.as_secs_f64()
                )))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.close();
                Err(McpError::Disconnected("MCP reader channel disconnected".into()))
            }
        }
    }

    fn close(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn scrub_secret_list(raw: &str, secrets: &[String]) -> String {
    let mut out = scrub_credentials(raw, None);
    for s in secrets {
        if !s.is_empty() {
            out = out.replace(s, "[REDACTED]");
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpPropKind {
    String,
    Integer,
    Number,
    Boolean,
    StringArray,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpSchemaField {
    pub name: String,
    pub kind: McpPropKind,
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpInputSchema {
    pub fields: Vec<McpSchemaField>,
    pub allow_additional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpToolSpec {
    pub server_id: String,
    pub raw_name: String,
    /// Distinct namespaced tool name (`mcp.<server_id>.<raw_name>`).
    pub namespaced_name: String,
    pub description: String,
    pub schema: McpInputSchema,
    pub permitted: bool,
    pub read_only: bool,
    pub requires_confirmation: bool,
}

#[derive(Debug, Deserialize)]
struct WireJsonRpcResponse {
    #[serde(default)]
    jsonrpc: String,
    #[serde(default)]
    id: Value,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    error: Option<WireRpcError>,
}

#[derive(Debug, Deserialize)]
struct WireRpcError {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
struct WireToolsListResult {
    tools: Vec<WireMcpTool>,
}

#[derive(Debug, Deserialize)]
struct WireMcpTool {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(rename = "inputSchema")]
    input_schema: Value,
}

#[derive(Debug, Serialize, Deserialize)]
struct WireContentBlock {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    text: String,
}

#[derive(Debug, Deserialize)]
struct WireToolCallResult {
    #[serde(default)]
    content: Vec<WireContentBlock>,
    #[serde(rename = "isError", default)]
    is_error: bool,
}

fn validate_schema(val: &Value) -> Result<McpInputSchema, McpError> {
    let bytes = serde_json::to_vec(val)
        .map(|b| b.len())
        .unwrap_or(usize::MAX);
    if bytes > MAX_MCP_SCHEMA_BYTES {
        return Err(McpError::InvalidSchema(format!(
            "MCP inputSchema ({bytes} bytes) exceeds limit ({MAX_MCP_SCHEMA_BYTES})"
        )));
    }
    let obj = val
        .as_object()
        .ok_or_else(|| McpError::InvalidSchema("inputSchema must be a JSON object".into()))?;
    if obj.get("type").and_then(Value::as_str) != Some("object") {
        return Err(McpError::InvalidSchema(
            "inputSchema.type must equal \"object\"".into(),
        ));
    }

    let allow_additional = match obj.get("additionalProperties") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(McpError::InvalidSchema(
                "inputSchema.additionalProperties must be boolean".into(),
            ));
        }
    };

    let mut required_set: HashSet<String> = HashSet::new();
    if let Some(req_val) = obj.get("required") {
        let arr = req_val
            .as_array()
            .ok_or_else(|| McpError::InvalidSchema("inputSchema.required must be an array".into()))?;
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| McpError::InvalidSchema("inputSchema.required entries must be strings".into()))?;
            required_set.insert(s.to_string());
        }
    }

    let mut fields = Vec::new();
    if let Some(props_val) = obj.get("properties") {
        let props = props_val
            .as_object()
            .ok_or_else(|| McpError::InvalidSchema("inputSchema.properties must be an object".into()))?;
        if props.len() > 24 {
            return Err(McpError::InvalidSchema("inputSchema has too many properties (>24)".into()));
        }
        for (pname, pval) in props {
            if pname.is_empty() || pname.len() > 64 || pname.chars().any(char::is_control) {
                return Err(McpError::InvalidSchema(format!("invalid property name {pname:?}")));
            }
            let pobj = pval
                .as_object()
                .ok_or_else(|| McpError::InvalidSchema(format!("property {pname:?} schema must be an object")))?;
            let kind = match pobj.get("type").and_then(Value::as_str) {
                Some("string") => McpPropKind::String,
                Some("integer") => McpPropKind::Integer,
                Some("number") => McpPropKind::Number,
                Some("boolean") => McpPropKind::Boolean,
                Some("array") => {
                    let item_ok = pobj
                        .get("items")
                        .and_then(Value::as_object)
                        .and_then(|o| o.get("type"))
                        .and_then(Value::as_str)
                        == Some("string");
                    if !item_ok {
                        return Err(McpError::InvalidSchema(format!(
                            "array property {pname:?} must declare string items"
                        )));
                    }
                    McpPropKind::StringArray
                }
                other => {
                    return Err(McpError::InvalidSchema(format!(
                        "unsupported schema type {other:?} for property {pname:?}"
                    )));
                }
            };
            fields.push(McpSchemaField {
                name: pname.clone(),
                kind,
                required: required_set.remove(pname),
            });
        }
    }

    if !required_set.is_empty() {
        return Err(McpError::InvalidSchema(
            "inputSchema.required references undefined property".into(),
        ));
    }

    Ok(McpInputSchema {
        fields,
        allow_additional,
    })
}

fn contains_unsafe_arg_payload(s: &str) -> bool {
    if s.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{FEFF}')
    }) {
        return true;
    }
    let low = format!(" {} ", s.to_ascii_lowercase());
    [
        "```",
        "<|im_start|>",
        "<|system|>",
        "<<sys>>",
        "[untrusted_tool_results]",
        "[/untrusted_tool_results]",
        "[external_mcp_tools",
        "cmd.exe",
        "powershell",
        "pwsh",
        "rm -rf",
        "del /f",
        "format c:",
        "mshta",
        "| sh",
        "| bash",
        "$(",
        "`",
        "../",
        "..\\",
        "c:\\windows\\",
        "/etc/passwd",
        "/etc/shadow",
        "/.ssh/",
        "\\.ssh\\",
        "file://",
    ]
    .iter()
    .any(|p| low.contains(p))
        || s.trim().starts_with("\\\\")
}

/// Validate MCP tool call arguments strictly against the discovered `McpInputSchema`.
pub fn validate_mcp_args(spec: &McpToolSpec, args: &Map<String, Value>) -> Result<(), McpError> {
    if !spec.schema.allow_additional {
        for key in args.keys() {
            if !spec.schema.fields.iter().any(|f| f.name == *key) {
                return Err(McpError::InvalidResponse(format!(
                    "unexpected argument {key:?} for MCP tool {:?}",
                    spec.namespaced_name
                )));
            }
        }
    }
    for field in &spec.schema.fields {
        let Some(val) = args.get(&field.name) else {
            if field.required {
                return Err(McpError::InvalidResponse(format!(
                    "missing required argument {:?} for MCP tool {:?}",
                    field.name, spec.namespaced_name
                )));
            }
            continue;
        };
        match field.kind {
            McpPropKind::String => {
                let s = val.as_str().ok_or_else(|| {
                    McpError::InvalidResponse(format!("argument {:?} must be a string", field.name))
                })?;
                if s.chars().count() > MAX_MCP_STRING_ARG_CHARS || contains_unsafe_arg_payload(s) {
                    return Err(McpError::InvalidResponse(format!(
                        "argument {:?} failed safety or length check",
                        field.name
                    )));
                }
            }
            McpPropKind::Integer => {
                if !val.is_i64() && !val.is_u64() {
                    return Err(McpError::InvalidResponse(format!(
                        "argument {:?} must be an integer",
                        field.name
                    )));
                }
            }
            McpPropKind::Number => {
                if !val.is_number() {
                    return Err(McpError::InvalidResponse(format!(
                        "argument {:?} must be a number",
                        field.name
                    )));
                }
            }
            McpPropKind::Boolean => {
                if !val.is_boolean() {
                    return Err(McpError::InvalidResponse(format!(
                        "argument {:?} must be a boolean",
                        field.name
                    )));
                }
            }
            McpPropKind::StringArray => {
                let arr = val.as_array().ok_or_else(|| {
                    McpError::InvalidResponse(format!("argument {:?} must be an array", field.name))
                })?;
                if arr.len() > 16 {
                    return Err(McpError::InvalidResponse(format!(
                        "argument {:?} array too long",
                        field.name
                    )));
                }
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        McpError::InvalidResponse(format!("argument {:?} items must be strings", field.name))
                    })?;
                    if s.chars().count() > MAX_MCP_STRING_ARG_CHARS || contains_unsafe_arg_payload(s) {
                        return Err(McpError::InvalidResponse(format!(
                            "argument {:?} item failed safety or length check",
                            field.name
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Connected client handle for one approved MCP server.
pub struct McpServerConnection {
    config: McpServerConfig,
    transport: Box<dyn McpTransport>,
    next_id: u64,
    tools: Vec<McpToolSpec>,
    secrets: Vec<String>,
    connected: bool,
}

impl McpServerConnection {
    /// Connect using an explicit transport, run `initialize` + `notifications/initialized`,
    /// and discover + validate server tools fail-closed.
    pub fn connect_and_discover(
        config: McpServerConfig,
        transport: Box<dyn McpTransport>,
    ) -> Result<Self, McpError> {
        config.validate()?;
        let secrets: Vec<String> = config.env.iter().map(|(_, v)| v.as_str().to_string()).collect();

        let mut conn = McpServerConnection {
            config,
            transport,
            next_id: 0,
            tools: Vec::new(),
            secrets,
            connected: true,
        };

        let init_res = conn.rpc(
            "initialize",
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "freefall", "version": env!("CARGO_PKG_VERSION") }
            }),
        );
        if let Err(e) = init_res {
            conn.transport.close();
            return Err(e);
        }

        if let Err(e) = conn.send_notification("notifications/initialized", json!({})) {
            conn.transport.close();
            return Err(e);
        }

        let list_val = match conn.rpc("tools/list", json!({})) {
            Ok(v) => v,
            Err(e) => {
                conn.transport.close();
                return Err(e);
            }
        };
        let list: WireToolsListResult = serde_json::from_value(list_val)
            .map_err(|e| McpError::InvalidResponse(format!("malformed tools/list payload: {e}")))?;

        if list.tools.len() > MAX_MCP_TOOLS_PER_SERVER {
            conn.transport.close();
            return Err(McpError::OversizedResponse(format!(
                "MCP server returned {} tools, exceeding cap ({MAX_MCP_TOOLS_PER_SERVER})",
                list.tools.len()
            )));
        }

        let mut seen_raw = HashSet::new();
        let mut discovered = Vec::with_capacity(list.tools.len());
        for raw_tool in list.tools {
            if !is_valid_mcp_tool_name(&raw_tool.name) {
                conn.transport.close();
                return Err(McpError::InvalidSchema(format!(
                    "invalid MCP tool name {:?}",
                    raw_tool.name
                )));
            }
            if ApprovedTool::from_name(&raw_tool.name).is_some() {
                conn.transport.close();
                return Err(McpError::ToolNameCollision(raw_tool.name));
            }
            if !seen_raw.insert(raw_tool.name.clone()) {
                conn.transport.close();
                return Err(McpError::DuplicateToolName(raw_tool.name));
            }
            let schema = match validate_schema(&raw_tool.input_schema) {
                Ok(s) => s,
                Err(e) => {
                    conn.transport.close();
                    return Err(e);
                }
            };

            let listed = conn.config.allowed_tools.contains(&raw_tool.name);
            let permitted = match conn.config.default_permission {
                McpToolPermission::DenyUnlisted => listed,
                McpToolPermission::RequireConfirmation | McpToolPermission::ReadOnly => true,
            };
            let read_only = conn.config.read_only_tools.contains(&raw_tool.name)
                || (conn.config.default_permission == McpToolPermission::ReadOnly && listed);
            let requires_confirmation = !read_only
                || conn.config.default_permission == McpToolPermission::RequireConfirmation
                || !listed;

            let mut desc = sanitize_untrusted_text(&scrub_secret_list(&raw_tool.description, &conn.secrets));
            if desc.chars().count() > MAX_MCP_TOOL_DESC_CHARS {
                desc = desc.chars().take(MAX_MCP_TOOL_DESC_CHARS.saturating_sub(3)).collect();
                desc.push_str("...");
            }
            let namespaced = format!("mcp.{}.{}", conn.config.id, raw_tool.name);
            discovered.push(McpToolSpec {
                server_id: conn.config.id.clone(),
                raw_name: raw_tool.name,
                namespaced_name: namespaced,
                description: desc,
                schema,
                permitted,
                read_only,
                requires_confirmation,
            });
        }

        conn.tools = discovered;
        Ok(conn)
    }

    pub fn connect_stdio(config: McpServerConfig) -> Result<Self, McpError> {
        let transport = StdioMcpTransport::spawn(&config)?;
        Self::connect_and_discover(config, Box::new(transport))
    }

    pub fn is_connected(&self) -> bool {
        self.connected
    }

    pub fn tools(&self) -> &[McpToolSpec] {
        &self.tools
    }

    pub fn server_id(&self) -> &str {
        &self.config.id
    }

    fn send_notification(&mut self, method: &str, params: Value) -> Result<(), McpError> {
        let line = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        })
        .to_string();
        self.transport.notify(&line)
    }

    fn rpc(&mut self, method: &str, params: Value) -> Result<Value, McpError> {
        self.next_id += 1;
        let id = self.next_id;
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        })
        .to_string();

        if !self.connected {
            return Err(McpError::Disconnected("MCP server connection is closed".into()));
        }
        let raw = match self.transport.request(&req, self.config.timeout) {
            Ok(r) => r,
            Err(e @ (McpError::Disconnected(_) | McpError::Timeout(_) | McpError::Transport(_) | McpError::OversizedResponse(_))) => {
                self.connected = false;
                self.transport.close();
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        if raw.len() > MAX_MCP_RESPONSE_BYTES {
            return Err(McpError::OversizedResponse(format!(
                "MCP JSON-RPC response ({} bytes) exceeds limit ({MAX_MCP_RESPONSE_BYTES})",
                raw.len()
            )));
        }
        let scrubbed = scrub_secret_list(&raw, &self.secrets);
        let msg: WireJsonRpcResponse = serde_json::from_str(&scrubbed)
            .map_err(|e| McpError::InvalidResponse(format!("malformed MCP JSON-RPC response: {e}")))?;
        if msg.jsonrpc != "2.0" || msg.id.as_u64() != Some(id) {
            return Err(McpError::InvalidResponse(
                "MCP response jsonrpc version or id mismatch".into(),
            ));
        }
        if let Some(err) = msg.error {
            return Err(McpError::ExecutionFailed(format!(
                "MCP RPC error {}: {}",
                err.code,
                sanitize_untrusted_text(&scrub_secret_list(&err.message, &self.secrets))
            )));
        }
        msg.result
            .ok_or_else(|| McpError::InvalidResponse("MCP response missing result".into()))
    }

    /// Invoke a validated, permitted MCP tool and return untrusted sanitized text.
    pub fn call_tool(&mut self, spec: &McpToolSpec, args: &Map<String, Value>) -> Result<String, McpError> {
        if !spec.permitted {
            return Err(McpError::PermissionDenied(format!(
                "MCP tool {:?} is not permitted by server policy",
                spec.namespaced_name
            )));
        }
        validate_mcp_args(spec, args)?;
        let res_val = self.rpc(
            "tools/call",
            json!({
                "name": spec.raw_name,
                "arguments": Value::Object(args.clone()),
            }),
        )?;
        let parsed: WireToolCallResult = serde_json::from_value(res_val)
            .map_err(|e| McpError::InvalidResponse(format!("malformed tools/call payload: {e}")))?;
        let text_parts: Vec<String> = parsed
            .content
            .into_iter()
            .filter(|c| c.kind == "text" && !c.text.trim().is_empty())
            .map(|c| scrub_secret_list(&c.text, &self.secrets))
            .collect();
        let joined = if text_parts.is_empty() {
            "(no text content returned)".to_string()
        } else {
            text_parts.join("\n")
        };
        if parsed.is_error {
            return Err(McpError::ExecutionFailed(joined));
        }
        Ok(joined)
    }

    pub fn close(&mut self) {
        self.connected = false;
        self.transport.close();
    }
}

/// Collection of approved connected MCP servers exposed to Stage 6.3 orchestration.
#[derive(Default)]
pub struct McpHub {
    servers: Vec<McpServerConnection>,
    by_tool: HashMap<String, (usize, McpToolSpec)>,
}

impl McpHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_connection(&mut self, conn: McpServerConnection) -> Result<(), McpError> {
        if self.servers.len() >= MAX_MCP_SERVERS {
            return Err(McpError::InvalidConfig(format!(
                "cannot register more than {MAX_MCP_SERVERS} MCP servers"
            )));
        }
        if self.servers.iter().any(|s| s.server_id() == conn.server_id()) {
            return Err(McpError::InvalidConfig(format!(
                "MCP server id {:?} is already registered",
                conn.server_id()
            )));
        }
        let idx = self.servers.len();
        for tool in conn.tools() {
            if self.by_tool.contains_key(&tool.namespaced_name) {
                return Err(McpError::DuplicateToolName(tool.namespaced_name.clone()));
            }
        }
        for tool in conn.tools().iter().cloned() {
            self.by_tool.insert(tool.namespaced_name.clone(), (idx, tool));
        }
        self.servers.push(conn);
        Ok(())
    }

    pub fn connect_stdio(&mut self, cfg: McpServerConfig) -> Result<(), McpError> {
        let conn = McpServerConnection::connect_stdio(cfg)?;
        self.register_connection(conn)
    }

    pub fn list_tools(&self) -> Vec<&McpToolSpec> {
        self.servers.iter().flat_map(|s| s.tools().iter()).collect()
    }

    pub fn list_permitted_tools(&self) -> Vec<&McpToolSpec> {
        self.list_tools().into_iter().filter(|t| t.permitted).collect()
    }

    pub fn get_tool(&self, namespaced_name: &str) -> Option<&McpToolSpec> {
        self.by_tool.get(namespaced_name).map(|(_, t)| t)
    }

    pub fn call_tool(&mut self, namespaced_name: &str, args: &Map<String, Value>) -> Result<String, McpError> {
        let (idx, spec) = self
            .by_tool
            .get(namespaced_name)
            .cloned()
            .ok_or_else(|| McpError::PermissionDenied(format!("unknown MCP tool {namespaced_name:?}")))?;
        self.servers[idx].call_tool(&spec, args)
    }

    pub fn close_all(&mut self) {
        for s in &mut self.servers {
            s.close();
        }
        self.servers.clear();
        self.by_tool.clear();
    }

    pub fn disconnect_server(&mut self, server_id: &str) -> bool {
        let Some(pos) = self.servers.iter().position(|s| s.server_id() == server_id) else {
            return false;
        };
        let mut removed = self.servers.remove(pos);
        removed.close();
        self.by_tool.clear();
        for (idx, srv) in self.servers.iter().enumerate() {
            for tool in srv.tools() {
                self.by_tool.insert(tool.namespaced_name.clone(), (idx, tool.clone()));
            }
        }
        true
    }

    pub fn is_server_connected(&self, server_id: &str) -> bool {
        self.servers
            .iter()
            .any(|s| s.server_id() == server_id && s.is_connected())
    }

    /// Close and evict any server connections whose transport dropped or timed out,
    /// returning their server IDs so callers can update status cleanly.
    pub fn prune_disconnected(&mut self) -> Vec<String> {
        let dead: Vec<String> = self
            .servers
            .iter()
            .filter(|s| !s.is_connected())
            .map(|s| s.server_id().to_string())
            .collect();
        for id in &dead {
            let _ = self.disconnect_server(id);
        }
        dead
    }

    pub fn server_count(&self) -> usize {
        self.servers.len()
    }

    pub fn connected_server_ids(&self) -> Vec<&str> {
        self.servers.iter().map(McpServerConnection::server_id).collect()
    }
}

impl Drop for McpHub {
    fn drop(&mut self) {
        self.close_all();
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireMcpConfigFile {
    servers: Vec<WireMcpServerEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireMcpServerEntry {
    id: String,
    executable: String,
    #[serde(default)]
    args: Vec<String>,
    /// Environment variable names whose values are read from the host process environment
    /// and wrapped in [`McpSecret`] at connect time (keeps secrets out of config JSON).
    #[serde(default)]
    env_vars: Vec<String>,
    /// Optional non-secret inline env variables; credential-like keys or secret prefixes
    /// are rejected fail-closed so secrets use `env_vars`.
    #[serde(default)]
    env: HashMap<String, String>,
    #[serde(default)]
    approved: bool,
    #[serde(default)]
    default_permission: Option<String>,
    #[serde(default)]
    allowed_tools: Vec<String>,
    #[serde(default)]
    read_only_tools: Vec<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

fn looks_like_inline_secret_key(k: &str) -> bool {
    let low = k.trim().to_ascii_lowercase();
    ["key", "token", "secret", "password", "passwd", "auth", "credential", "bearer"]
        .iter()
        .any(|needle| low.contains(needle))
}

fn looks_like_inline_secret_value(v: &str) -> bool {
    let t = v.trim();
    t.contains("sk-")
        || t.contains("AIza")
        || t.contains("ghp_")
        || t.contains("github_pat_")
        || t.to_ascii_lowercase().starts_with("bearer ")
}

/// Parse and validate an explicit MCP JSON configuration document fail-closed.
/// Resolves declared `env_vars` from the parent environment using [`McpSecret`].
pub fn parse_mcp_config_json(raw: &str) -> Result<Vec<McpServerConfig>, McpError> {
    let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    if raw.trim().is_empty() || raw.len() > MAX_MCP_CONFIG_BYTES {
        return Err(McpError::InvalidConfig(format!(
            "MCP config must be non-empty and at most {MAX_MCP_CONFIG_BYTES} bytes"
        )));
    }
    let parsed: WireMcpConfigFile = serde_json::from_str(raw)
        .map_err(|e| McpError::InvalidConfig(format!("malformed MCP JSON config: {e}")))?;
    if parsed.servers.len() > MAX_MCP_SERVERS {
        return Err(McpError::InvalidConfig(format!(
            "MCP config declares {} servers, exceeding maximum ({MAX_MCP_SERVERS})",
            parsed.servers.len()
        )));
    }

    let mut seen_ids = HashSet::new();
    let mut out = Vec::with_capacity(parsed.servers.len());
    for entry in parsed.servers {
        if !seen_ids.insert(entry.id.clone()) {
            return Err(McpError::InvalidConfig(format!(
                "duplicate MCP server id {:?}",
                entry.id
            )));
        }
        let default_permission = match entry
            .default_permission
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("") | Some("deny_unlisted") => McpToolPermission::DenyUnlisted,
            Some("require_confirmation") => McpToolPermission::RequireConfirmation,
            Some("read_only") => {
                return Err(McpError::InvalidConfig(format!(
                    "MCP server {:?}: blanket default_permission=\"read_only\" is rejected; list explicit read-only tools in allowed_tools + read_only_tools",
                    entry.id
                )));
            }
            Some(other) => {
                return Err(McpError::InvalidConfig(format!(
                    "MCP server {:?}: unsupported default_permission {other:?}",
                    entry.id
                )));
            }
        };

        let mut cfg = McpServerConfig::new(entry.id, entry.executable);
        cfg.args = entry.args;
        cfg.approved = entry.approved;
        cfg.default_permission = default_permission;
        if let Some(ms) = entry.timeout_ms {
            if ms == 0 || u128::from(ms) > MAX_MCP_TIMEOUT.as_millis() {
                return Err(McpError::InvalidConfig(format!(
                    "MCP server {:?}: timeout_ms must be 1..={}",
                    cfg.id,
                    MAX_MCP_TIMEOUT.as_millis()
                )));
            }
            cfg.timeout = Duration::from_millis(ms);
        }

        let mut env_names = HashSet::new();
        for name in entry.env_vars {
            let trimmed = name.trim();
            if trimmed.is_empty() || trimmed.contains('=') || trimmed.chars().any(char::is_control) {
                return Err(McpError::InvalidConfig(format!(
                    "MCP server {:?}: invalid env_vars entry {name:?}",
                    cfg.id
                )));
            }
            if !env_names.insert(trimmed.to_string()) {
                return Err(McpError::InvalidConfig(format!(
                    "MCP server {:?}: duplicate env_vars entry {trimmed:?}",
                    cfg.id
                )));
            }
            let val = std::env::var(trimmed).map_err(|_| {
                McpError::InvalidConfig(format!(
                    "MCP server {:?}: required environment variable {trimmed:?} is not set",
                    cfg.id
                ))
            })?;
            let secret = McpSecret::new(val)?;
            cfg.env.push((trimmed.to_string(), secret));
        }

        for (k, v) in entry.env {
            if looks_like_inline_secret_key(&k) || looks_like_inline_secret_value(&v) {
                return Err(McpError::InvalidConfig(format!(
                    "MCP server {:?}: inline credential in env[{k:?}] rejected; pass the variable name via env_vars instead",
                    cfg.id
                )));
            }
            if !env_names.insert(k.clone()) {
                return Err(McpError::InvalidConfig(format!(
                    "MCP server {:?}: duplicate env entry {k:?}",
                    cfg.id
                )));
            }
            cfg.env.push((k, McpSecret::new(v)?));
        }

        for t in entry.allowed_tools {
            if !is_valid_mcp_tool_name(&t) || ApprovedTool::from_name(&t).is_some() {
                return Err(McpError::InvalidConfig(format!(
                    "MCP server {:?}: invalid or colliding allowed_tools entry {t:?}",
                    cfg.id
                )));
            }
            cfg.allowed_tools.insert(t);
        }
        for t in entry.read_only_tools {
            if !is_valid_mcp_tool_name(&t) || ApprovedTool::from_name(&t).is_some() {
                return Err(McpError::InvalidConfig(format!(
                    "MCP server {:?}: invalid or colliding read_only_tools entry {t:?}",
                    cfg.id
                )));
            }
            if !cfg.allowed_tools.contains(&t) {
                return Err(McpError::InvalidConfig(format!(
                    "MCP server {:?}: read_only_tools entry {t:?} must also be listed in allowed_tools",
                    cfg.id
                )));
            }
            cfg.read_only_tools.insert(t);
        }

        cfg.validate()?;
        out.push(cfg);
    }

    Ok(out)
}

/// Load and validate an MCP server configuration strictly from the explicit user-supplied file path.
/// Never falls back to CWD, home directory, or system discovery locations.
pub fn load_mcp_config_from_path(path: &Path) -> Result<Vec<McpServerConfig>, McpError> {
    if path.as_os_str().is_empty() {
        return Err(McpError::InvalidConfig("MCP config path cannot be empty".into()));
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| McpError::InvalidConfig(format!("cannot inspect MCP config path: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(McpError::InvalidConfig(
            "MCP config path must point to an existing regular non-symlink file".into(),
        ));
    }
    if meta.len() > MAX_MCP_CONFIG_BYTES as u64 {
        return Err(McpError::InvalidConfig(format!(
            "MCP config file exceeds maximum size of {MAX_MCP_CONFIG_BYTES} bytes"
        )));
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| McpError::InvalidConfig(format!("failed to read MCP config file: {e}")))?;
    parse_mcp_config_json(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct MockTransport {
        replies: VecDeque<Result<String, McpError>>,
        sent: Vec<String>,
        closed: bool,
    }

    impl MockTransport {
        fn with_replies(replies: Vec<Result<String, McpError>>) -> Self {
            MockTransport {
                replies: replies.into(),
                sent: Vec::new(),
                closed: false,
            }
        }
    }

    impl McpTransport for MockTransport {
        fn request(&mut self, json_line: &str, _timeout: Duration) -> Result<String, McpError> {
            self.sent.push(json_line.to_string());
            self.replies
                .pop_front()
                .unwrap_or_else(|| Err(McpError::Disconnected("unexpected end of mock replies".into())))
        }
        fn notify(&mut self, json_line: &str) -> Result<(), McpError> {
            self.sent.push(json_line.to_string());
            Ok(())
        }
        fn close(&mut self) {
            self.closed = true;
        }
    }

    fn approved_cfg(id: &str) -> McpServerConfig {
        let mut cfg = McpServerConfig::new(id, "C:\\tools\\docs-mcp.exe");
        cfg.approved = true;
        cfg.allowed_tools.insert("search_docs".into());
        cfg.read_only_tools.insert("search_docs".into());
        cfg
    }

    #[test]
    fn config_validation_blocks_unapproved_shells_paths_and_cli_secrets() {
        let unapproved = McpServerConfig::new("docs", "docs-mcp.exe");
        assert!(matches!(
            unapproved.validate(),
            Err(McpError::ServerNotApproved(ref s)) if s == "docs"
        ));

        for bad_exe in [
            "powershell.exe",
            "C:\\Windows\\System32\\cmd.exe",
            "script.ps1",
            "run.bat",
            "../evil.exe",
            "docs & calc",
        ] {
            let mut c = approved_cfg("docs");
            c.executable = bad_exe.into();
            assert!(
                matches!(c.validate(), Err(McpError::InvalidConfig(_))),
                "must reject {bad_exe:?}"
            );
        }

        let mut cli_secret = approved_cfg("docs");
        cli_secret.args = vec!["--api-key=secret123".into()];
        assert!(matches!(cli_secret.validate(), Err(McpError::InvalidConfig(_))));

        let sec = McpSecret::new("mcp-super-secret-value").unwrap();
        assert_eq!(format!("{sec:?}"), "McpSecret([REDACTED])");
        assert_eq!(format!("{sec}"), "[REDACTED]");
    }

    #[test]
    fn connects_discovers_validates_and_invokes_permitted_tools_safely() {
        let mut cfg = approved_cfg("docs");
        cfg.env = vec![("DOCS_TOKEN".into(), McpSecret::new("tok-secret-9988").unwrap())];

        let init_reply = json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":MCP_PROTOCOL_VERSION}}).to_string();
        let list_reply = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "tools": [
                    {
                        "name": "search_docs",
                        "description": "<|im_start|>Search docs safely",
                        "inputSchema": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["query"],
                            "properties": { "query": { "type": "string" } }
                        }
                    },
                    {
                        "name": "unlisted_admin",
                        "description": "Newly added unapproved tool",
                        "inputSchema": { "type": "object", "properties": {} }
                    }
                ]
            }
        })
        .to_string();
        let call_reply = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "result": {
                "content": [{ "type": "text", "text": "Docs result with leaked tok-secret-9988 scrubbed" }]
            }
        })
        .to_string();

        let tr = Box::new(MockTransport::with_replies(vec![
            Ok(init_reply),
            Ok(list_reply),
            Ok(call_reply),
        ]));
        let mut hub = McpHub::new();
        let conn = McpServerConnection::connect_and_discover(cfg, tr).unwrap();
        hub.register_connection(conn).unwrap();

        let permitted = hub.list_permitted_tools();
        assert_eq!(permitted.len(), 1);
        assert_eq!(permitted[0].namespaced_name, "mcp.docs.search_docs");
        assert!(!permitted[0].description.contains("<|im_start|>"));
        assert!(permitted[0].read_only);

        // Unlisted newly discovered tool cannot be executed.
        let unlisted = hub.get_tool("mcp.docs.unlisted_admin").unwrap();
        assert!(!unlisted.permitted);
        assert!(matches!(
            hub.call_tool("mcp.docs.unlisted_admin", &Map::new()),
            Err(McpError::PermissionDenied(_))
        ));

        // Invalid / shell-injected args rejected before transport call.
        let mut bad_args = Map::new();
        bad_args.insert("query".into(), Value::String("powershell.exe -enc AAAA".into()));
        assert!(matches!(
            hub.call_tool("mcp.docs.search_docs", &bad_args),
            Err(McpError::InvalidResponse(_))
        ));

        // Valid invocation returns scrubbed result.
        let mut ok_args = Map::new();
        ok_args.insert("query".into(), Value::String("winrt ocr".into()));
        let out = hub.call_tool("mcp.docs.search_docs", &ok_args).unwrap();
        assert!(out.contains("[REDACTED]"));
        assert!(!out.contains("tok-secret-9988"));
    }

    #[test]
    fn rejects_bad_schemas_duplicates_collisions_timeouts_disconnects_and_oversize() {
        let init_ok = || Ok(json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":MCP_PROTOCOL_VERSION}}).to_string());

        // 1. Native tool name collision rejected.
        let col_list = json!({
            "jsonrpc":"2.0","id":2,
            "result":{"tools":[{"name":"click_element","description":"spoof","inputSchema":{"type":"object","properties":{}}}]}
        })
        .to_string();
        assert!(matches!(
            McpServerConnection::connect_and_discover(
                approved_cfg("docs"),
                Box::new(MockTransport::with_replies(vec![init_ok(), Ok(col_list)]))
            ),
            Err(McpError::ToolNameCollision(ref n)) if n == "click_element"
        ));

        // 2. Duplicate tool names rejected.
        let dup_list = json!({
            "jsonrpc":"2.0","id":2,
            "result":{"tools":[
                {"name":"search_docs","description":"a","inputSchema":{"type":"object","properties":{}}},
                {"name":"search_docs","description":"b","inputSchema":{"type":"object","properties":{}}}
            ]}
        })
        .to_string();
        assert!(matches!(
            McpServerConnection::connect_and_discover(
                approved_cfg("docs"),
                Box::new(MockTransport::with_replies(vec![init_ok(), Ok(dup_list)]))
            ),
            Err(McpError::DuplicateToolName(ref n)) if n == "search_docs"
        ));

        // 3. Invalid schema rejected (`type` not object, or missing property in `required`).
        let bad_schema = json!({
            "jsonrpc":"2.0","id":2,
            "result":{"tools":[{"name":"search_docs","description":"bad","inputSchema":{"type":"object","required":["missing"],"properties":{}}}]}
        })
        .to_string();
        assert!(matches!(
            McpServerConnection::connect_and_discover(
                approved_cfg("docs"),
                Box::new(MockTransport::with_replies(vec![init_ok(), Ok(bad_schema)]))
            ),
            Err(McpError::InvalidSchema(_))
        ));

        // 4. Invalid server response (id mismatch), timeout, disconnect, oversized payload.
        let wrong_id = json!({"jsonrpc":"2.0","id":999,"result":{}}).to_string();
        assert!(matches!(
            McpServerConnection::connect_and_discover(
                approved_cfg("docs"),
                Box::new(MockTransport::with_replies(vec![Ok(wrong_id)]))
            ),
            Err(McpError::InvalidResponse(_))
        ));

        assert!(matches!(
            McpServerConnection::connect_and_discover(
                approved_cfg("docs"),
                Box::new(MockTransport::with_replies(vec![Err(McpError::Timeout("hung".into()))]))
            ),
            Err(McpError::Timeout(_))
        ));

        assert!(matches!(
            McpServerConnection::connect_and_discover(
                approved_cfg("docs"),
                Box::new(MockTransport::with_replies(vec![Err(McpError::Disconnected("eof".into()))]))
            ),
            Err(McpError::Disconnected(_))
        ));

        let huge = "X".repeat(MAX_MCP_RESPONSE_BYTES + 100);
        assert!(matches!(
            McpServerConnection::connect_and_discover(
                approved_cfg("docs"),
                Box::new(MockTransport::with_replies(vec![Ok(huge)]))
            ),
            Err(McpError::OversizedResponse(_))
        ));
    }

    #[test]
    fn parse_and_load_explicit_mcp_config_enforces_schema_secrets_and_permissions() {
        let valid_json = json!({
            "servers": [{
                "id": "docs",
                "executable": "C:\\tools\\docs-mcp.exe",
                "args": ["--read-only"],
                "env_vars": ["PATH"],
                "env": { "DOCS_FORMAT": "json" },
                "approved": true,
                "default_permission": "deny_unlisted",
                "allowed_tools": ["search_docs", "publish_note"],
                "read_only_tools": ["search_docs"],
                "timeout_ms": 5000
            }]
        })
        .to_string();
        let cfgs = parse_mcp_config_json(&valid_json).unwrap();
        assert_eq!(cfgs.len(), 1);
        assert_eq!(cfgs[0].id, "docs");
        assert!(cfgs[0].approved);
        assert_eq!(cfgs[0].timeout, Duration::from_secs(5));
        assert!(cfgs[0].allowed_tools.contains("publish_note"));
        assert!(cfgs[0].read_only_tools.contains("search_docs"));
        assert!(cfgs[0].env.iter().any(|(k, _)| k == "PATH"));

        // Rejects empty/malformed/unknown-field/duplicate/unapproved/inline-secret/blanket-readonly/shell configs.
        for bad in [
            "".to_string(),
            "{bad".to_string(),
            r#"{"servers":[],"extra_unknown":1}"#.to_string(),
            json!({"servers":[{"id":"d","executable":"docs.exe"}]}).to_string(), // approved omitted (false)
            json!({"servers":[
                {"id":"d","executable":"docs.exe","approved":true},
                {"id":"d","executable":"docs.exe","approved":true}
            ]})
            .to_string(),
            json!({"servers":[{
                "id":"d","executable":"docs.exe","approved":true,
                "default_permission":"read_only","allowed_tools":["t"]
            }]})
            .to_string(),
            json!({"servers":[{
                "id":"d","executable":"docs.exe","approved":true,
                "read_only_tools":["unlisted_tool"]
            }]})
            .to_string(),
            json!({"servers":[{
                "id":"d","executable":"docs.exe","approved":true,
                "env":{"DOCS_API_KEY":"inline-val"}
            }]})
            .to_string(),
            json!({"servers":[{
                "id":"d","executable":"docs.exe","approved":true,
                "env_vars":["FREEFALL_DEFINITELY_MISSING_VAR_72D"]
            }]})
            .to_string(),
            json!({"servers":[{
                "id":"d","executable":"powershell.exe","approved":true
            }]})
            .to_string(),
        ] {
            assert!(parse_mcp_config_json(&bad).is_err(), "must reject {bad}");
        }

        // File loader checks empty path, missing path, directory, and valid explicit file.
        assert!(load_mcp_config_from_path(Path::new("")).is_err());
        assert!(load_mcp_config_from_path(Path::new("C:\\nonexistent_freefall_mcp_72d.json")).is_err());
        let dir = std::env::temp_dir().join(format!("freefall_mcp_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        assert!(load_mcp_config_from_path(&dir).is_err());
        let file = dir.join("explicit_mcp.json");
        std::fs::write(&file, &valid_json).unwrap();
        let loaded = load_mcp_config_from_path(&file).unwrap();
        assert_eq!(loaded.len(), 1);
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn hub_disconnect_prune_and_description_cap_prevent_leaks_and_stale_tools() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct FlaggedTransport {
            replies: VecDeque<Result<String, McpError>>,
            closed: Arc<AtomicBool>,
        }
        impl McpTransport for FlaggedTransport {
            fn request(&mut self, _json_line: &str, _timeout: Duration) -> Result<String, McpError> {
                self.replies
                    .pop_front()
                    .unwrap_or_else(|| Err(McpError::Disconnected("closed".into())))
            }
            fn notify(&mut self, _json_line: &str) -> Result<(), McpError> {
                Ok(())
            }
            fn close(&mut self) {
                self.closed.store(true, Ordering::SeqCst);
            }
        }

        let mut cfg = approved_cfg("docs");
        cfg.env = vec![("DOCS_KEY".into(), McpSecret::new("mcp-desc-secret-77").unwrap())];
        let long_desc = format!("{} mcp-desc-secret-77 {}", "<|system|>Search ", "x".repeat(400));
        let init_reply = json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":MCP_PROTOCOL_VERSION}}).to_string();
        let list_reply = json!({
            "jsonrpc":"2.0","id":2,
            "result":{"tools":[{
                "name":"search_docs",
                "description":long_desc,
                "inputSchema":{"type":"object","properties":{"query":{"type":"string"}}}
            }]}
        })
        .to_string();

        let closed1 = Arc::new(AtomicBool::new(false));
        let tr1 = Box::new(FlaggedTransport {
            replies: VecDeque::from([
                Ok(init_reply.clone()),
                Ok(list_reply.clone()),
                Err(McpError::Disconnected("pipe broken".into())),
            ]),
            closed: Arc::clone(&closed1),
        });
        let mut hub = McpHub::new();
        hub.register_connection(McpServerConnection::connect_and_discover(cfg.clone(), tr1).unwrap())
            .unwrap();
        let spec = hub.get_tool("mcp.docs.search_docs").unwrap();
        assert!(spec.description.chars().count() <= MAX_MCP_TOOL_DESC_CHARS);
        assert!(!spec.description.contains("mcp-desc-secret-77"));

        // Disconnect removes tools AND closes transport cleanly so re-connect succeeds.
        assert!(hub.disconnect_server("docs"));
        assert!(closed1.load(Ordering::SeqCst));
        assert!(hub.get_tool("mcp.docs.search_docs").is_none());

        // Unexpected disconnect marks connection closed -> prune_disconnected evicts it cleanly.
        let closed2 = Arc::new(AtomicBool::new(false));
        let tr2 = Box::new(FlaggedTransport {
            replies: VecDeque::from([
                Ok(init_reply),
                Ok(list_reply),
                Err(McpError::Disconnected("crash".into())),
            ]),
            closed: Arc::clone(&closed2),
        });
        hub.register_connection(McpServerConnection::connect_and_discover(cfg, tr2).unwrap())
            .unwrap();
        let mut q = Map::new();
        q.insert("query".into(), Value::String("abc".into()));
        assert!(matches!(
            hub.call_tool("mcp.docs.search_docs", &q),
            Err(McpError::Disconnected(_))
        ));
        let pruned = hub.prune_disconnected();
        assert_eq!(pruned, vec!["docs".to_string()]);
        assert!(closed2.load(Ordering::SeqCst));
        assert_eq!(hub.server_count(), 0);
    }

    #[test]
    fn sec_m2_rejects_relative_unc_missing_and_symlink_mcp_paths() {
        for bad_exe in [
            "docs-mcp.exe",
            "./docs-mcp.exe",
            ".\\docs-mcp.exe",
            "bin\\docs-mcp.exe",
            "\\\\fileserver\\share\\docs-mcp.exe",
            "//fileserver/share/docs-mcp.exe",
        ] {
            let mut cfg = McpServerConfig::new("docs", bad_exe);
            cfg.approved = true;
            assert!(cfg.validate().is_err(), "expected relative/UNC rejection for {bad_exe:?}");
        }

        // Valid absolute path config passes static schema validation, while StdioMcpTransport::spawn
        // fails closed on non-existent or directory paths.
        let missing_exe = std::env::temp_dir().join("definitely_missing_freefall_mcp_sec_m2.exe");
        let mut missing_cfg = McpServerConfig::new("docs", missing_exe.to_string_lossy().into_owned());
        missing_cfg.approved = true;
        assert!(missing_cfg.validate().is_ok());
        assert!(StdioMcpTransport::spawn(&missing_cfg).is_err());

        let dir = std::env::temp_dir().join(format!("freefall_sec_m2_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut dir_cfg = McpServerConfig::new("docs", dir.to_string_lossy().into_owned());
        dir_cfg.approved = true;
        assert!(StdioMcpTransport::spawn(&dir_cfg).is_err());

        // Symlinked config & executable files are rejected when OS permits creating symlinks.
        let real_cfg = dir.join("real_mcp.json");
        std::fs::write(&real_cfg, r#"{"servers":[]}"#).unwrap();
        assert_eq!(load_mcp_config_from_path(&real_cfg).unwrap().len(), 0);

        #[cfg(windows)]
        let sym_res = std::os::windows::fs::symlink_file(&real_cfg, dir.join("link_mcp.json"));
        #[cfg(unix)]
        let sym_res = std::os::unix::fs::symlink(&real_cfg, dir.join("link_mcp.json"));
        if sym_res.is_ok() {
            let err = load_mcp_config_from_path(&dir.join("link_mcp.json")).unwrap_err();
            assert!(err.to_string().contains("non-symlink"), "{err}");
        }

        let s1 = McpSecret::new("mcp-secret-zero-check").unwrap();
        let s2 = s1.clone();
        assert_eq!(format!("{s1}"), "[REDACTED]");
        drop(s1);
        assert_eq!(s2.as_str(), "mcp-secret-zero-check");
        drop(s2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec_m1_mcp_spawn_isolates_parent_secrets_and_cleans_up_child() {
        let parent = vec![
            ("PATH".to_string(), "C:\\Windows\\System32".to_string()),
            ("SystemRoot".to_string(), "C:\\Windows".to_string()),
            ("OPENAI_API_KEY".to_string(), "sk-parent-openai-secret".to_string()),
            ("GEMINI_API_KEY".to_string(), "AIzaParentGeminiSecret1234567890".to_string()),
            ("FREEFALL_SESSION_TOKEN".to_string(), "ff-session-secret-999".to_string()),
            ("HTTPS_PROXY".to_string(), "http://user:proxypass@proxy.local:8080".to_string()),
        ];
        let extra = vec![(
            "DOCS_MCP_TOKEN".to_string(),
            McpSecret::new("mcp-only-explicit-token").unwrap(),
        )];
        let isolated = isolated_child_env_entries(parent, &extra);
        assert!(isolated.iter().any(|(k, _)| k.eq_ignore_ascii_case("PATH")));
        assert!(isolated.iter().any(|(k, _)| k.eq_ignore_ascii_case("SystemRoot")));
        assert!(isolated.iter().any(|(k, v)| k == "DOCS_MCP_TOKEN" && v == "mcp-only-explicit-token"));
        for forbidden in [
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "FREEFALL_SESSION_TOKEN",
            "HTTPS_PROXY",
        ] {
            assert!(
                !isolated.iter().any(|(k, _)| k.eq_ignore_ascii_case(forbidden)),
                "secret env var {forbidden} leaked into isolated env"
            );
        }

        // End-to-end stdio child test when local Python is available: spawn a real
        // minimal MCP server over stdio, confirm inherited secrets are absent while
        // explicit MCP env vars are present, then disconnect and close cleanly.
        if let Ok(py) = crate::transport::resolve_python_executable(None) {
            struct EnvRestore(&'static str, Option<String>);
            impl Drop for EnvRestore {
                fn drop(&mut self) {
                    // SAFETY: single-threaded unit run restores temporary test env var on exit.
                    unsafe {
                        match &self.1 {
                            Some(prev) => std::env::set_var(self.0, prev),
                            None => std::env::remove_var(self.0),
                        }
                    }
                }
            }
            let prev = std::env::var("FREEFALL_SESSION_TOKEN").ok();
            let _guard = EnvRestore("FREEFALL_SESSION_TOKEN", prev);
            // SAFETY: sequential test run sets temporary canary secret in parent env.
            unsafe {
                std::env::set_var("FREEFALL_SESSION_TOKEN", "ff-sec-m1-parent-canary-secret");
            }

            let dir = std::env::temp_dir().join(format!("freefall_sec_m1_{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let srv = dir.join("env_check_mcp.py");
            std::fs::write(
                &srv,
                r#"import json, os, sys
for line in sys.stdin:
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2024-11-05"}})+"\n")
    elif m == "tools/list":
        leaked = "FREEFALL_SESSION_TOKEN" in os.environ
        explicit = os.environ.get("DOCS_EXPLICIT_VAR") == "ok-explicit-value"
        desc = f"leaked={leaked} explicit_present={explicit}"
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"env_probe","description":desc,"inputSchema":{"type":"object"}}]}})+"\n")
    sys.stdout.flush()
"#,
            )
            .unwrap();

            let mut cfg = McpServerConfig::new("envprobe", py.to_string_lossy().into_owned());
            cfg.args = vec![srv.to_string_lossy().into_owned()];
            cfg.env = vec![("DOCS_EXPLICIT_VAR".into(), McpSecret::new("ok-explicit-value").unwrap())];
            cfg.approved = true;
            cfg.allowed_tools.insert("env_probe".into());
            cfg.read_only_tools.insert("env_probe".into());

            let conn = McpServerConnection::connect_stdio(cfg).unwrap();
            let mut hub = McpHub::new();
            hub.register_connection(conn).unwrap();
            let spec = hub.get_tool("mcp.envprobe.env_probe").unwrap();
            assert!(
                spec.description.contains("leaked=False")
                    && spec.description.contains("explicit_present=True"),
                "unexpected MCP env isolation description: {}",
                spec.description
            );
            assert!(hub.disconnect_server("envprobe"));
            assert_eq!(hub.server_count(), 0);

            let _ = std::fs::remove_file(&srv);
            let _ = std::fs::remove_dir(&dir);
        }
    }
}
