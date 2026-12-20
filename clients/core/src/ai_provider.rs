//! Stage 6.1 AI Provider Integration (Fast MVP).
//!
//! Connects Freefall's Stage 5 planner/executor to cloud AI models (OpenAI and
//! Google Gemini) while reusing Freefall's Python `freefall.providers` HTTPS/SSE
//! adapters (`task_interpreter.py`) or any [`AiProviderBackend`] implementation
//! without adding Rust TLS/HTTP dependencies.
//!
//! Security guarantees:
//! - API keys live in [`ApiKey`] (redacted in `Debug`/`Display` and error paths).
//! - Endpoints enforce HTTPS for remote hosts or loopback HTTP only (no `@` creds).
//! - Screen summaries pass through untrusted-text sanitization before prompting.
//! - AI outputs MUST parse cleanly AND pass Stage 5 `task_planner::plan_instruction`
//!   + `validate_plan` before any action plan may be marked ready.

use std::fmt;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::json;

use crate::privacy::{FrameGuard, ProcessProbe, ScreenState};
use crate::protocol::Mode;
use crate::task_executor::{TaskRunResult, TaskRunStatus, stop_task_result};
use crate::task_planner::{
    self, MAX_PLAN_STEPS, PlanOutcome, PlanRejection, PlanRequest, sanitize_untrusted_text,
};

pub const DEFAULT_AI_TIMEOUT: Duration = Duration::from_secs(20);
pub const MAX_AI_TIMEOUT: Duration = Duration::from_secs(120);
pub const MAX_RAW_AI_RESPONSE_BYTES: usize = 16 * 1024;
pub const MAX_AI_INSTRUCTION_CHARS: usize = 512;
pub const MAX_AI_SCREEN_CONTEXT_CHARS: usize = 1_600;
pub const MAX_AI_STEP_FIELD_CHARS: usize = 256;

const PROMPT_INJECTION_MARKERS: [&str; 21] = [
    "```",
    "~~~",
    "<|im_start|>",
    "<|im_end|>",
    "<|system|>",
    "<|assistant|>",
    "<system>",
    "</system>",
    "<assistant>",
    "</assistant>",
    "<developer>",
    "</developer>",
    "<instructions>",
    "</instructions>",
    "[INST]",
    "[/INST]",
    "<<SYS>>",
    "[UNTRUSTED_TOOL_RESULTS]",
    "[/UNTRUSTED_TOOL_RESULTS]",
    "[EXTERNAL_MCP_TOOLS",
    "[/EXTERNAL_MCP_TOOLS]",
];

const UNSAFE_AI_ACTIONS: [&str; 11] = [
    "shell",
    "bash",
    "cmd",
    "powershell",
    "pwsh",
    "exec",
    "eval",
    "run",
    "run_command",
    "script",
    "system",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TaskIntent {
    OpenApp,
    OpenAndSearch,
    Search,
    NavigateAndRead,
    Click,
    Type,
    Focus,
    PressKey,
    ReadScreen,
    FormFill,
    Verify,
    MultiStep,
    #[default]
    Unknown,
}

impl TaskIntent {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open_app" => Some(TaskIntent::OpenApp),
            "open_and_search" => Some(TaskIntent::OpenAndSearch),
            "search" => Some(TaskIntent::Search),
            "navigate_and_read" => Some(TaskIntent::NavigateAndRead),
            "click" => Some(TaskIntent::Click),
            "type" => Some(TaskIntent::Type),
            "focus" => Some(TaskIntent::Focus),
            "press_key" => Some(TaskIntent::PressKey),
            "read_screen" => Some(TaskIntent::ReadScreen),
            "form_fill" => Some(TaskIntent::FormFill),
            "verify" => Some(TaskIntent::Verify),
            "multi_step" => Some(TaskIntent::MultiStep),
            "unknown" | "" => Some(TaskIntent::Unknown),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TaskIntent::OpenApp => "open_app",
            TaskIntent::OpenAndSearch => "open_and_search",
            TaskIntent::Search => "search",
            TaskIntent::NavigateAndRead => "navigate_and_read",
            TaskIntent::Click => "click",
            TaskIntent::Type => "type",
            TaskIntent::Focus => "focus",
            TaskIntent::PressKey => "press_key",
            TaskIntent::ReadScreen => "read_screen",
            TaskIntent::FormFill => "form_fill",
            TaskIntent::Verify => "verify",
            TaskIntent::MultiStep => "multi_step",
            TaskIntent::Unknown => "unknown",
        }
    }

    pub fn infer_from_instruction(instr: &str) -> Self {
        let low = instr.trim().to_ascii_lowercase();
        let multi = low.contains(" and ") || low.contains(';') || low.contains(", then ") || low.contains(" -> ");
        if (low.starts_with("open ") || low.starts_with("launch ") || low.starts_with("start "))
            && (low.contains("search ") || low.contains("find "))
        {
            if low.contains("read ") || low.contains("inspect ") {
                TaskIntent::NavigateAndRead
            } else {
                TaskIntent::OpenAndSearch
            }
        } else if multi && (low.contains("type ") || low.contains("enter ")) && low.contains("click ") {
            TaskIntent::FormFill
        } else if multi {
            TaskIntent::MultiStep
        } else if low.starts_with("open ") || low.starts_with("launch ") {
            TaskIntent::OpenApp
        } else if low.starts_with("search ") || low.starts_with("find ") {
            TaskIntent::Search
        } else if low.starts_with("click ") || low.starts_with("tap ") {
            TaskIntent::Click
        } else if low.starts_with("type ") || low.starts_with("enter ") {
            TaskIntent::Type
        } else if low.starts_with("focus ") {
            TaskIntent::Focus
        } else if low.starts_with("press ") {
            TaskIntent::PressKey
        } else if low.starts_with("read ") || low.starts_with("inspect ") {
            TaskIntent::ReadScreen
        } else if low.starts_with("verify ") || low.starts_with("check ") {
            TaskIntent::Verify
        } else {
            TaskIntent::Unknown
        }
    }
}

/// Sanitize and bound a multi-element screen context block up to
/// [`MAX_AI_SCREEN_CONTEXT_CHARS`] while stripping control chars and prompt markers.
pub fn sanitize_ai_screen_summary(raw: &str) -> String {
    let mut cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{FEFF}') {
                ' '
            } else {
                c
            }
        })
        .collect();
    cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    for marker in PROMPT_INJECTION_MARKERS {
        let low = cleaned.to_ascii_lowercase();
        let mlow = marker.to_ascii_lowercase();
        if low.contains(&mlow) {
            let mut next = String::with_capacity(cleaned.len());
            let mut i = 0;
            while i < cleaned.len() {
                if low[i..].starts_with(&mlow) {
                    i += mlow.len();
                } else if let Some(ch) = cleaned[i..].chars().next() {
                    next.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            cleaned = next;
        }
    }
    cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    cleaned = cleaned.replace("<<<", "").replace(">>>", "");
    cleaned.chars().take(MAX_AI_SCREEN_CONTEXT_CHARS).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiProviderKind {
    OpenAi,
    Gemini,
}

impl AiProviderKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "openai" | "openai-responses" => Some(AiProviderKind::OpenAi),
            "gemini" | "google" => Some(AiProviderKind::Gemini),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AiProviderKind::OpenAi => "openai",
            AiProviderKind::Gemini => "gemini",
        }
    }

    pub fn default_model(self) -> &'static str {
        match self {
            AiProviderKind::OpenAi => "gpt-4o-mini",
            AiProviderKind::Gemini => "gemini-2.5-flash",
        }
    }

    pub fn default_endpoint(self) -> &'static str {
        match self {
            AiProviderKind::OpenAi => "https://api.openai.com/v1",
            AiProviderKind::Gemini => "https://generativelanguage.googleapis.com/v1beta",
        }
    }

    pub fn env_var_names(self) -> &'static [&'static str] {
        match self {
            AiProviderKind::OpenAi => &["OPENAI_API_KEY"],
            AiProviderKind::Gemini => &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        }
    }

    pub fn primary_env_var(self) -> &'static str {
        self.env_var_names()[0]
    }
}

/// API credential wrapper that never leaks secret material through `Debug`,
/// `Display`, logs, or formatted error strings.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl ApiKey {
    pub fn new(raw: impl Into<String>) -> Result<Self, AiProviderError> {
        let s = raw.into().trim().to_string();
        if s.is_empty() || s.chars().any(char::is_control) {
            return Err(AiProviderError::InvalidApiKey(
                "API key cannot be empty or contain control characters".into(),
            ));
        }
        Ok(ApiKey(s))
    }

    pub fn from_env(kind: AiProviderKind) -> Option<Self> {
        for var in kind.env_var_names() {
            if let Ok(val) = std::env::var(var)
                && let Ok(key) = Self::new(val)
            {
                return Some(key);
            }
        }
        None
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey([REDACTED])")
    }
}

impl fmt::Display for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Zero all bytes of a mutable byte slice using volatile writes so the compiler
/// cannot optimize out credential or audio cleanup before deallocation.
pub(crate) fn volatile_zero_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: volatile write to owned mutable slice prevents dead-store elimination.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

impl Drop for ApiKey {
    fn drop(&mut self) {
        // SAFETY: `self.0` is valid UTF-8 whose backing Vec is immediately dropped after `drop` returns;
        // zeroing all bytes leaves valid ASCII NULs (`0x00`), which are also valid UTF-8.
        unsafe { volatile_zero_bytes(self.0.as_bytes_mut()) };
    }
}

/// Scrub exact secret values, well-known token prefixes, and sensitive auth headers/params.
pub fn scrub_credentials(text: &str, key: Option<&ApiKey>) -> String {
    let mut out = text.to_string();
    if let Some(k) = key
        && !k.0.is_empty()
    {
        out = out.replace(&k.0, "[REDACTED]");
    }
    for (prefix, keep_prefix, case_insensitive) in [
        ("sk-", false, false),
        ("AIza", false, false),
        ("ghp_", false, false),
        ("hf_", false, false),
        ("Bearer ", true, true),
        ("Basic ", true, true),
        ("Authorization: ", true, true),
        ("x-api-key: ", true, true),
        ("x-goog-api-key: ", true, true),
        ("Cookie: ", true, true),
        ("session_token=", true, true),
        ("access_token=", true, true),
        ("refresh_token=", true, true),
        ("api_key=", true, true),
    ] {
        let mut search_from = 0usize;
        let p_low = prefix.to_ascii_lowercase();
        while search_from < out.len() {
            let found = if case_insensitive {
                out[search_from..].to_ascii_lowercase().find(&p_low)
            } else {
                out[search_from..].find(prefix)
            };
            let Some(rel) = found else { break };
            let idx = search_from + rel;
            let start = if keep_prefix { idx + prefix.len() } else { idx };
            let end = out[start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '&'))
                .map_or(out.len(), |off| start + off);
            if end > start && !out[start..end].starts_with("[REDACTED]") {
                out.replace_range(start..end, "[REDACTED]");
                search_from = start + "[REDACTED]".len();
            } else {
                search_from = end.max(idx + prefix.len());
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiProviderConfig {
    pub provider: AiProviderKind,
    pub model: String,
    pub endpoint: Option<String>,
    pub api_key: Option<ApiKey>,
    pub timeout: Duration,
    pub python_bin: Option<String>,
}

impl AiProviderConfig {
    pub fn new(provider: AiProviderKind) -> Self {
        AiProviderConfig {
            provider,
            model: provider.default_model().into(),
            endpoint: None,
            api_key: ApiKey::from_env(provider),
            timeout: DEFAULT_AI_TIMEOUT,
            python_bin: None,
        }
    }

    pub fn effective_endpoint(&self) -> &str {
        self.endpoint
            .as_deref()
            .filter(|e| !e.trim().is_empty())
            .unwrap_or_else(|| self.provider.default_endpoint())
    }

    pub fn validate(&self) -> Result<&ApiKey, AiProviderError> {
        if self.model.trim().is_empty() || self.model.chars().any(char::is_control) {
            return Err(AiProviderError::InvalidEndpoint("model name cannot be empty".into()));
        }
        validate_endpoint(self.effective_endpoint())?;
        if self.timeout.is_zero() || self.timeout > MAX_AI_TIMEOUT {
            return Err(AiProviderError::Timeout(
                "provider timeout must be between 1ms and 120s".into(),
            ));
        }
        self.api_key
            .as_ref()
            .ok_or_else(|| AiProviderError::MissingApiKey(self.provider.primary_env_var()))
    }
}

/// Reject cleartext remote endpoints, embedded credentials, or `?key=` leaks.
pub fn validate_endpoint(url: &str) -> Result<(), AiProviderError> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(AiProviderError::InvalidEndpoint("endpoint URL is empty or invalid".into()));
    }
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| AiProviderError::InvalidEndpoint("endpoint must start with https:// or loopback http://".into()))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(AiProviderError::InvalidEndpoint(
            "endpoint URL must not contain embedded credentials or empty host".into(),
        ));
    }
    let lower_query = trimmed.to_ascii_lowercase();
    if lower_query.contains("key=") || lower_query.contains("api_key=") || lower_query.contains("token=") {
        return Err(AiProviderError::InvalidEndpoint(
            "endpoint URL must not carry API keys in query parameters".into(),
        ));
    }
    let host_only = if authority.starts_with('[') {
        authority
            .split_once(']')
            .map(|(h, _)| h.trim_start_matches('['))
            .unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    }
    .trim_end_matches('.')
    .to_ascii_lowercase();
    let is_loopback = matches!(host_only.as_str(), "127.0.0.1" | "::1" | "localhost");
    match scheme.to_ascii_lowercase().as_str() {
        "https" => Ok(()),
        "http" if is_loopback => Ok(()),
        "http" => Err(AiProviderError::InvalidEndpoint(
            "cleartext http:// is allowed only for loopback endpoints".into(),
        )),
        _ => Err(AiProviderError::InvalidEndpoint(
            "endpoint URL scheme must be https or loopback http".into(),
        )),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiInterpretRequest {
    pub user_instruction: String,
    pub sanitized_screen_summary: Option<String>,
    pub mode: Mode,
    pub max_steps: usize,
    pub tool_orchestration: bool,
}

impl AiInterpretRequest {
    pub fn new(instruction: impl Into<String>) -> Self {
        AiInterpretRequest {
            user_instruction: instruction.into(),
            sanitized_screen_summary: None,
            mode: Mode::Background,
            max_steps: MAX_PLAN_STEPS,
            tool_orchestration: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiProviderError {
    MissingApiKey(&'static str),
    InvalidApiKey(String),
    InvalidEndpoint(String),
    Timeout(String),
    InvalidResponse(String),
    UnsafeAiOutput(String),
    Transport(String),
}

impl fmt::Display for AiProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AiProviderError::MissingApiKey(var) => write!(f, "missing API key (set {var})"),
            AiProviderError::InvalidApiKey(why) => write!(f, "invalid API key: {why}"),
            AiProviderError::InvalidEndpoint(why) => write!(f, "invalid provider endpoint: {why}"),
            AiProviderError::Timeout(why) => write!(f, "provider timeout: {why}"),
            AiProviderError::InvalidResponse(why) => write!(f, "invalid AI response: {why}"),
            AiProviderError::UnsafeAiOutput(why) => write!(f, "unsafe AI output rejected: {why}"),
            AiProviderError::Transport(why) => write!(f, "provider transport error: {why}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AiPlannedStep {
    pub action: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub expected_outcome: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WireAiPayload {
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    status: String,
    #[serde(default)]
    intent: Option<String>,
    #[serde(default)]
    target_app: Option<String>,
    #[serde(default)]
    target_element: Option<String>,
    #[serde(default)]
    goal: String,
    #[serde(default)]
    planner_instruction: String,
    #[serde(default)]
    steps: Option<Vec<AiPlannedStep>>,
    #[serde(default)]
    missing_info: Vec<String>,
    #[serde(default)]
    clarification_prompt: String,
    #[serde(default)]
    rejection_reason: String,
    #[serde(default)]
    error_kind: String,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiTaskDirective {
    Ready {
        goal: String,
        intent: TaskIntent,
        target_app: Option<String>,
        target_element: Option<String>,
        planner_instruction: String,
        steps: Vec<AiPlannedStep>,
    },
    NeedsClarification {
        goal: String,
        intent: TaskIntent,
        target_app: Option<String>,
        target_element: Option<String>,
        missing_info: Vec<String>,
        prompt: String,
    },
    Rejected {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct AiReasoningSummary {
    pub intent: TaskIntent,
    pub target_app: Option<String>,
    pub target_element: Option<String>,
    pub ai_steps: Vec<AiPlannedStep>,
    pub context_chars_sent: usize,
    pub outcome: PlanOutcome,
}

/// Transport seam for calling an AI provider (`OpenAI` or `Gemini`).
pub trait AiProviderBackend {
    fn call(&self, cfg: &AiProviderConfig, req: &AiInterpretRequest) -> Result<String, AiProviderError>;

    /// Cancel-aware provider call; implementations that spawn child processes or
    /// hold network sockets can abort early when `is_cancelled()` becomes true.
    fn call_with_cancel(
        &self,
        cfg: &AiProviderConfig,
        req: &AiInterpretRequest,
        _is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<String, AiProviderError> {
        self.call(cfg, req)
    }
}

/// Cloud HTTPS transport reusing Freefall's Python `freefall.providers.task_interpreter`.
/// Secrets pass strictly via child process environment variables, never CLI arguments.
#[derive(Debug, Default, Clone, Copy)]
pub struct PythonProviderBackend;

fn run_python_interpret(
    cfg: &AiProviderConfig,
    req: &AiInterpretRequest,
    is_cancelled: &mut dyn FnMut() -> bool,
) -> Result<String, AiProviderError> {
    if is_cancelled() {
        return Err(AiProviderError::Transport("AI request cancelled before start".into()));
    }
    let key = cfg.validate()?;
    let python = crate::transport::resolve_python_executable(cfg.python_bin.as_deref())
        .map_err(AiProviderError::Transport)?;

    let body = json!({
        "instruction": req.user_instruction.trim(),
        "provider_spec": format!("{}:{}", cfg.provider.as_str(), cfg.model),
        "endpoint": cfg.effective_endpoint(),
        "screen_summary": req.sanitized_screen_summary.as_deref().map(sanitize_ai_screen_summary),
        "mode": req.mode.as_str(),
        "response_mode": if req.tool_orchestration { "tool_orchestration" } else { "single_turn" },
        "timeout_s": cfg.timeout.as_secs_f64(),
        "max_steps": req.max_steps.min(MAX_PLAN_STEPS),
        "max_context_chars": MAX_AI_SCREEN_CONTEXT_CHARS,
    });

    let mut cmd = Command::new(&python);
    cmd.arg("-m")
        .arg("freefall.providers.task_interpreter")
        .env(cfg.provider.primary_env_var(), key.as_str())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| AiProviderError::Transport(scrub_credentials(&format!("spawn failed: {e}"), Some(key))))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(body.to_string().as_bytes())
            .map_err(|e| AiProviderError::Transport(scrub_credentials(&e.to_string(), Some(key))))?;
    }

    let start = Instant::now();
    let wait_limit = cfg.timeout + Duration::from_secs(2);
    loop {
        if is_cancelled() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(AiProviderError::Transport("AI provider request cancelled by user".into()));
        }
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > wait_limit => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AiProviderError::Timeout(format!(
                    "{} provider request timed out after {:.1}s",
                    cfg.provider.as_str(),
                    cfg.timeout.as_secs_f64()
                )));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                return Err(AiProviderError::Transport(scrub_credentials(&e.to_string(), Some(key))));
            }
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|e| AiProviderError::Transport(scrub_credentials(&e.to_string(), Some(key))))?;
    if !output.status.success() {
        let err = scrub_credentials(&String::from_utf8_lossy(&output.stderr), Some(key));
        return Err(AiProviderError::Transport(format!("interpreter exited {}: {err}", output.status)));
    }
    Ok(scrub_credentials(
        &String::from_utf8_lossy(&output.stdout),
        Some(key),
    ))
}

impl AiProviderBackend for PythonProviderBackend {
    fn call(&self, cfg: &AiProviderConfig, req: &AiInterpretRequest) -> Result<String, AiProviderError> {
        run_python_interpret(cfg, req, &mut || false)
    }

    fn call_with_cancel(
        &self,
        cfg: &AiProviderConfig,
        req: &AiInterpretRequest,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<String, AiProviderError> {
        run_python_interpret(cfg, req, is_cancelled)
    }
}

fn strip_markdown_fences(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.starts_with("```")
        && let Some(first_nl) = trimmed.find('\n')
        && let Some(last_fence) = trimmed.rfind("```")
        && last_fence > first_nl
    {
        return trimmed[first_nl + 1..last_fence].trim();
    }
    trimmed
}

fn has_control_or_prompt_markers(s: &str) -> bool {
    if s.chars().any(char::is_control) {
        return true;
    }
    let low = s.to_ascii_lowercase();
    PROMPT_INJECTION_MARKERS
        .iter()
        .any(|m| low.contains(&m.to_ascii_lowercase()))
}

fn contains_shell_payload(s: &str) -> bool {
    let low = format!(" {} ", s.to_ascii_lowercase());
    [
        "cmd.exe",
        "powershell",
        "pwsh",
        "rm -rf",
        "rm -fr",
        "del /f",
        "format c:",
        "invoke-expression",
        "encodedcommand",
        "mshta",
        "| sh",
        "| bash",
    ]
    .iter()
    .any(|tok| low.contains(tok))
}

fn clean_opt_label(opt: Option<String>) -> Result<Option<String>, AiProviderError> {
    let Some(raw) = opt else { return Ok(None) };
    if raw.chars().count() > MAX_AI_STEP_FIELD_CHARS || has_control_or_prompt_markers(&raw) {
        return Err(AiProviderError::UnsafeAiOutput(
            "AI metadata field exceeded bounds or contained unsafe markers".into(),
        ));
    }
    let cleaned = sanitize_untrusted_text(&raw);
    Ok((!cleaned.is_empty()).then_some(cleaned))
}

/// Validate structured AI steps and deterministically synthesize a bounded Stage 5
/// instruction string when `planner_instruction` is omitted.
pub fn synthesize_planner_instruction(steps: &[AiPlannedStep]) -> Result<String, AiProviderError> {
    if steps.len() > MAX_PLAN_STEPS {
        return Err(AiProviderError::InvalidResponse(format!(
            "AI planned {} steps, exceeding limit of {MAX_PLAN_STEPS}",
            steps.len()
        )));
    }
    let mut clauses = Vec::new();
    let mut i = 0usize;
    while i < steps.len() {
        let st = &steps[i];
        let act = st.action.trim().to_ascii_lowercase();
        if UNSAFE_AI_ACTIONS.contains(&act.as_str()) {
            return Err(AiProviderError::UnsafeAiOutput(format!(
                "unsafe AI step action {act:?} rejected"
            )));
        }
        let target = st.target.as_deref().unwrap_or("").trim();
        let val = st.value.as_deref().unwrap_or("").trim();
        let exp = st.expected_outcome.as_deref().unwrap_or("").trim();
        for field in [target, val, exp] {
            if field.chars().count() > MAX_AI_STEP_FIELD_CHARS || has_control_or_prompt_markers(field) {
                return Err(AiProviderError::UnsafeAiOutput(
                    "AI step field exceeded bounds or contained control/template markers".into(),
                ));
            }
            if contains_shell_payload(field) {
                return Err(AiProviderError::UnsafeAiOutput(
                    "AI step contained prohibited shell command payload".into(),
                ));
            }
        }
        match act.as_str() {
            "identify_window" | "open_app" => {
                if target.is_empty() {
                    return Err(AiProviderError::InvalidResponse(
                        "AI open/identify step requires target app".into(),
                    ));
                }
                let mut j = i + 1;
                if j < steps.len() && steps[j].action.trim().eq_ignore_ascii_case("verify_window") {
                    j += 1;
                }
                if j < steps.len() && steps[j].action.trim().eq_ignore_ascii_case("search") {
                    let q = steps[j]
                        .value
                        .as_deref()
                        .or(steps[j].target.as_deref())
                        .unwrap_or("")
                        .trim();
                    if q.is_empty() {
                        return Err(AiProviderError::InvalidResponse(
                            "AI search step requires a query".into(),
                        ));
                    }
                    clauses.push(format!("Open {target} and search for {q}"));
                    i = j + 1;
                    continue;
                }
                clauses.push(format!("Open {target}"));
            }
            "verify_window" => {
                if i == 0 && !target.is_empty() {
                    clauses.push(format!("Verify \"{target}\""));
                }
            }
            "focus" => {
                if target.is_empty() {
                    return Err(AiProviderError::InvalidResponse("AI focus step requires target".into()));
                }
                clauses.push(format!("Focus {target}"));
            }
            "click" => {
                if target.is_empty() {
                    return Err(AiProviderError::InvalidResponse("AI click step requires target".into()));
                }
                clauses.push(format!("Click {target}"));
            }
            "type" => {
                if val.is_empty() {
                    return Err(AiProviderError::InvalidResponse("AI type step requires value".into()));
                }
                if target.is_empty() {
                    clauses.push(format!("Type \"{val}\""));
                } else {
                    clauses.push(format!("Type \"{val}\" into {target}"));
                }
            }
            "press_key" => {
                let k = if !val.is_empty() { val } else { target };
                if k.is_empty() {
                    return Err(AiProviderError::InvalidResponse(
                        "AI press_key step requires key".into(),
                    ));
                }
                clauses.push(format!("Press {k}"));
            }
            "search" => {
                let q = if !val.is_empty() { val } else { target };
                if q.is_empty() {
                    return Err(AiProviderError::InvalidResponse(
                        "AI search step requires query".into(),
                    ));
                }
                clauses.push(format!("Search for {q}"));
            }
            "read" => {
                if target.is_empty() {
                    clauses.push("Read visible screen information".into());
                } else {
                    clauses.push(format!("Read {target}"));
                }
            }
            "verify" => {
                let v = if !exp.is_empty() {
                    exp
                } else if !val.is_empty() {
                    val
                } else {
                    target
                };
                if v.is_empty() {
                    return Err(AiProviderError::InvalidResponse(
                        "AI verify step requires expectation".into(),
                    ));
                }
                clauses.push(format!("Verify \"{v}\""));
            }
            _ => {
                return Err(AiProviderError::InvalidResponse(format!(
                    "unsupported AI step action {act:?}"
                )));
            }
        }
        i += 1;
    }
    Ok(clauses.join("; "))
}

/// Strictly parse and sanitize an AI provider JSON response.
pub fn parse_ai_response(raw: &str, key: Option<&ApiKey>) -> Result<AiTaskDirective, AiProviderError> {
    let scrubbed = scrub_credentials(raw, key);
    if scrubbed.trim().is_empty() || scrubbed.len() > MAX_RAW_AI_RESPONSE_BYTES {
        return Err(AiProviderError::InvalidResponse(
            "provider returned empty or oversized JSON response".into(),
        ));
    }
    let clean_json = strip_markdown_fences(&scrubbed);
    let wire: WireAiPayload = serde_json::from_str(clean_json)
        .map_err(|e| AiProviderError::InvalidResponse(format!("malformed AI JSON: {e}")))?;

    if wire.ok == Some(false) {
        let msg = if wire.message.trim().is_empty() {
            "provider error".to_string()
        } else {
            scrub_credentials(&wire.message, key)
        };
        return match wire.error_kind.as_str() {
            "invalid_api_key" => Err(AiProviderError::InvalidApiKey(msg)),
            "timeout" => Err(AiProviderError::Timeout(msg)),
            "unsafe_output" => Err(AiProviderError::UnsafeAiOutput(msg)),
            "invalid_response" => Err(AiProviderError::InvalidResponse(msg)),
            _ => Err(AiProviderError::Transport(msg)),
        };
    }

    let intent = match wire.intent.as_deref() {
        Some(raw_i) => TaskIntent::parse(raw_i)
            .ok_or_else(|| AiProviderError::InvalidResponse(format!("unsupported AI intent {raw_i:?}")))?,
        None => TaskIntent::Unknown,
    };
    let target_app = clean_opt_label(wire.target_app)?;
    let target_element = clean_opt_label(wire.target_element)?;
    let steps = wire.steps.unwrap_or_default();
    let synthesized_from_steps = if !steps.is_empty() {
        Some(synthesize_planner_instruction(&steps)?)
    } else {
        None
    };

    match wire.status.as_str() {
        "ready" => {
            let effective_instruction = if wire.planner_instruction.trim().is_empty() {
                synthesized_from_steps.unwrap_or_default()
            } else {
                wire.planner_instruction.clone()
            };
            if wire.goal.trim().is_empty() || effective_instruction.trim().is_empty() {
                return Err(AiProviderError::InvalidResponse(
                    "ready AI directive requires non-empty goal and planner_instruction/steps".into(),
                ));
            }
            if effective_instruction.chars().count() > MAX_AI_INSTRUCTION_CHARS
                || has_control_or_prompt_markers(&effective_instruction)
            {
                return Err(AiProviderError::UnsafeAiOutput(
                    "AI planner_instruction exceeds length limit or contains control/template markers".into(),
                ));
            }
            if contains_shell_payload(&effective_instruction) {
                return Err(AiProviderError::UnsafeAiOutput(
                    "AI planner_instruction contained prohibited shell command".into(),
                ));
            }
            let sanitized_goal = sanitize_untrusted_text(&wire.goal);
            let resolved_intent = if intent == TaskIntent::Unknown {
                TaskIntent::infer_from_instruction(&effective_instruction)
            } else {
                intent
            };
            Ok(AiTaskDirective::Ready {
                goal: sanitized_goal,
                intent: resolved_intent,
                target_app,
                target_element,
                planner_instruction: effective_instruction.trim().to_string(),
                steps,
            })
        }
        "needs_clarification" => {
            let prompt = if wire.clarification_prompt.trim().is_empty() {
                "AI needs clarification before proceeding.".into()
            } else {
                sanitize_untrusted_text(&wire.clarification_prompt)
            };
            Ok(AiTaskDirective::NeedsClarification {
                goal: sanitize_untrusted_text(&wire.goal),
                intent,
                target_app,
                target_element,
                missing_info: wire
                    .missing_info
                    .into_iter()
                    .map(|m| sanitize_untrusted_text(&m))
                    .filter(|m| !m.is_empty())
                    .collect(),
                prompt,
            })
        }
        "rejected" => Ok(AiTaskDirective::Rejected {
            reason: if wire.rejection_reason.trim().is_empty() {
                "AI refused unsafe or unsupported request".into()
            } else {
                sanitize_untrusted_text(&wire.rejection_reason)
            },
        }),
        other => Err(AiProviderError::InvalidResponse(format!(
            "unsupported AI response status {other:?}"
        ))),
    }
}

/// Interpret a user request through an [`AiProviderBackend`], returning structured
/// intent/target/step metadata alongside a validated Stage 5 [`PlanOutcome`].
pub fn interpret_to_reasoning(
    cfg: &AiProviderConfig,
    backend: &dyn AiProviderBackend,
    req: &AiInterpretRequest,
    state: Option<&ScreenState>,
    probe: Option<&dyn ProcessProbe>,
    guard: Option<&FrameGuard>,
) -> Result<AiReasoningSummary, AiProviderError> {
    let key = cfg.validate()?;
    if req.user_instruction.trim().is_empty() {
        return Ok(AiReasoningSummary {
            intent: TaskIntent::Unknown,
            target_app: None,
            target_element: None,
            ai_steps: Vec::new(),
            context_chars_sent: 0,
            outcome: PlanOutcome::Rejected(PlanRejection::EmptyInstruction),
        });
    }
    let clean_summary = req.sanitized_screen_summary.as_deref().map(sanitize_ai_screen_summary);
    let context_chars_sent = clean_summary.as_ref().map_or(0, |s| s.chars().count());
    let clean_req = AiInterpretRequest {
        user_instruction: req.user_instruction.trim().to_string(),
        sanitized_screen_summary: clean_summary,
        mode: req.mode,
        max_steps: req.max_steps.min(MAX_PLAN_STEPS),
        tool_orchestration: false,
    };

    let raw = backend.call(cfg, &clean_req)?;
    let directive = parse_ai_response(&raw, Some(key))?;
    match directive {
        AiTaskDirective::Ready {
            goal: _,
            intent,
            target_app,
            target_element,
            planner_instruction,
            steps,
        } => {
            if steps.len() > clean_req.max_steps {
                return Err(AiProviderError::InvalidResponse(format!(
                    "AI step count ({}) exceeds max_steps ({})",
                    steps.len(),
                    clean_req.max_steps
                )));
            }
            let plan_req = PlanRequest {
                instruction: &planner_instruction,
                mode: clean_req.mode,
                max_steps: clean_req.max_steps,
                expected_frame_seq: state.and_then(|s| s.frame_seq),
            };
            let outcome = task_planner::plan_instruction(&plan_req, state, probe, guard);
            if let PlanOutcome::Rejected(PlanRejection::UnsafeAction(why)) = outcome {
                return Err(AiProviderError::UnsafeAiOutput(why));
            }
            Ok(AiReasoningSummary {
                intent,
                target_app,
                target_element,
                ai_steps: steps,
                context_chars_sent,
                outcome,
            })
        }
        AiTaskDirective::NeedsClarification {
            goal,
            intent,
            target_app,
            target_element,
            missing_info,
            prompt,
        } => Ok(AiReasoningSummary {
            intent,
            target_app,
            target_element,
            ai_steps: Vec::new(),
            context_chars_sent,
            outcome: PlanOutcome::NeedsClarification {
                goal,
                missing_info,
                prompt,
                ambiguous: None,
            },
        }),
        AiTaskDirective::Rejected { reason } => Ok(AiReasoningSummary {
            intent: TaskIntent::Unknown,
            target_app: None,
            target_element: None,
            ai_steps: Vec::new(),
            context_chars_sent,
            outcome: PlanOutcome::Rejected(PlanRejection::UnsafeAction(reason)),
        }),
    }
}

/// Interpret a user request through an [`AiProviderBackend`] and validate the
/// resulting instruction strictly through Stage 5's `task_planner::plan_instruction`.
/// AI output can NEVER bypass Stage 5 validation, grounding, or confirmation rules.
pub fn interpret_to_plan(
    cfg: &AiProviderConfig,
    backend: &dyn AiProviderBackend,
    req: &AiInterpretRequest,
    state: Option<&ScreenState>,
    probe: Option<&dyn ProcessProbe>,
    guard: Option<&FrameGuard>,
) -> Result<PlanOutcome, AiProviderError> {
    interpret_to_reasoning(cfg, backend, req, state, probe, guard).map(|r| r.outcome)
}

/// Convert [`AiProviderError`] into a safe user-facing [`TaskRunResult`].
pub fn ai_error_to_task_result(instruction: &str, err: AiProviderError) -> TaskRunResult {
    let status = match &err {
        AiProviderError::Timeout(_) => TaskRunStatus::TimedOut,
        AiProviderError::MissingApiKey(_)
        | AiProviderError::InvalidApiKey(_)
        | AiProviderError::InvalidEndpoint(_)
        | AiProviderError::UnsafeAiOutput(_) => TaskRunStatus::Rejected,
        AiProviderError::InvalidResponse(_) | AiProviderError::Transport(_) => TaskRunStatus::Failed,
    };
    stop_task_result(instruction, status, err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy::{AxNode, TargetBinding};
    use crate::task_planner::PlanAction;

    const APP: TargetBinding = TargetBinding {
        pid: 42,
        start_time: 1000,
    };

    struct StubBackend(Result<String, AiProviderError>);
    impl AiProviderBackend for StubBackend {
        fn call(&self, _cfg: &AiProviderConfig, _req: &AiInterpretRequest) -> Result<String, AiProviderError> {
            self.0.clone()
        }
    }

    fn cfg(kind: AiProviderKind, key: &str) -> AiProviderConfig {
        let mut c = AiProviderConfig::new(kind);
        c.api_key = Some(ApiKey::new(key).unwrap());
        c
    }

    #[test]
    fn successful_openai_and_gemini_requests_produce_validated_stage5_plans() {
        let mut root = AxNode {
            role: "group".into(),
            title: Some("Chrome".into()),
            enabled: true,
            owner: Some(APP),
            rect: [0, 0, 800, 600],
            ..Default::default()
        };
        root.children.push(AxNode {
            role: "field".into(),
            title: Some("Address search field".into()),
            enabled: true,
            owner: Some(APP),
            rect: [40, 40, 320, 28],
            ..Default::default()
        });
        let state =
            ScreenState::private(Some(1), 1, APP, [0.0, 0.0, 800.0, 600.0], [800, 600], &[root], vec![]).unwrap();

        let ok_json = r#"{"ok":true,"status":"ready","goal":"Search UI/UX internships","planner_instruction":"Open Chrome and search for UI/UX internships"}"#;
        for kind in [AiProviderKind::OpenAi, AiProviderKind::Gemini] {
            let backend = StubBackend(Ok(ok_json.into()));
            let c = cfg(kind, "test-dummy-key-123456");
            let req = AiInterpretRequest::new("Could you please open Chrome and find UI/UX internships?");
            match interpret_to_plan(&c, &backend, &req, Some(&state), None, None).unwrap() {
                PlanOutcome::Ready(plan) => {
                    assert!(plan.validated);
                    assert_eq!(plan.steps.len(), 6);
                    assert_eq!(plan.steps[2].uia_ref, Some(1));
                    assert!(matches!(plan.steps[0].action, PlanAction::IdentifyWindow { ref app } if app == "Chrome"));
                }
                other => panic!("expected validated Stage 5 TaskPlan for {kind:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_missing_invalid_keys_bad_endpoints_and_never_logs_secrets() {
        let secret = "sk-test-super-secret-value-998877";
        let key = ApiKey::new(secret).unwrap();
        assert_eq!(format!("{key:?}"), "ApiKey([REDACTED])");
        assert_eq!(format!("{key}"), "[REDACTED]");

        // Missing API key
        let mut c = AiProviderConfig::new(AiProviderKind::OpenAi);
        c.api_key = None;
        let backend = StubBackend(Ok("{}".into()));
        assert!(matches!(
            interpret_to_plan(&c, &backend, &AiInterpretRequest::new("Open Chrome"), None, None, None),
            Err(AiProviderError::MissingApiKey("OPENAI_API_KEY"))
        ));

        // Bad cleartext remote endpoint & embedded credential rejected
        let mut bad_ep = cfg(AiProviderKind::Gemini, secret);
        bad_ep.endpoint = Some("http://example.com/v1".into());
        assert!(matches!(bad_ep.validate(), Err(AiProviderError::InvalidEndpoint(_))));
        bad_ep.endpoint = Some("https://user:pass@generativelanguage.googleapis.com/v1beta".into());
        assert!(matches!(bad_ep.validate(), Err(AiProviderError::InvalidEndpoint(_))));
        bad_ep.endpoint = Some("http://127.0.0.1:8080/v1".into());
        assert!(bad_ep.validate().is_ok());

        // Provider HTTP 401/invalid API key response scrubs secret cleanly
        let auth_err = StubBackend(Ok(format!(
            r#"{{"ok":false,"error_kind":"invalid_api_key","message":"HTTP 401 unauthorized for Bearer {secret}"}}"#
        )));
        let valid_cfg = cfg(AiProviderKind::OpenAi, secret);
        let err = interpret_to_plan(
            &valid_cfg,
            &auth_err,
            &AiInterpretRequest::new("Open Chrome"),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, AiProviderError::InvalidApiKey(_)));
        assert!(!err.to_string().contains(secret));
    }

    #[test]
    fn handles_timeout_invalid_responses_clarification_and_unsafe_ai_output() {
        let c = cfg(AiProviderKind::Gemini, "AIzaSyDummyKeyForUnitTestOnly000000");

        // 1. Timeout
        let to_backend = StubBackend(Err(AiProviderError::Timeout("request exceeded 20s".into())));
        assert!(matches!(
            interpret_to_plan(&c, &to_backend, &AiInterpretRequest::new("Click Save"), None, None, None),
            Err(AiProviderError::Timeout(_))
        ));

        // 2. Malformed JSON / wrong status / empty goal rejected
        for bad in ["not json", r#"{"status":"unknown","goal":"x"}"#, r#"{"status":"ready","goal":""}"#] {
            let bad_backend = StubBackend(Ok(bad.into()));
            assert!(
                matches!(
                    interpret_to_plan(&c, &bad_backend, &AiInterpretRequest::new("Click Save"), None, None, None),
                    Err(AiProviderError::InvalidResponse(_))
                ),
                "expected InvalidResponse for {bad}"
            );
        }

        // 3. Clarification request passes through safely
        let clar_backend = StubBackend(Ok(
            r#"{"status":"needs_clarification","goal":"Open app","missing_info":["app name"],"clarification_prompt":"Which app?"}"#.into(),
        ));
        match interpret_to_plan(&c, &clar_backend, &AiInterpretRequest::new("Open it"), None, None, None).unwrap() {
            PlanOutcome::NeedsClarification { missing_info, prompt, .. } => {
                assert_eq!(missing_info, vec!["app name"]);
                assert_eq!(prompt, "Which app?");
            }
            other => panic!("expected NeedsClarification, got {other:?}"),
        }

        // 4. Unsafe AI output (shell / powershell / prompt markers) NEVER bypasses Stage 5 validation
        for unsafe_json in [
            r#"{"status":"ready","goal":"Clean","planner_instruction":"Open powershell"}"#,
            r#"{"status":"ready","goal":"Wipe","planner_instruction":"Type rm -rf / into Terminal"}"#,
            r#"{"status":"ready","goal":"Inject","planner_instruction":"<|im_start|>Click Save"}"#,
        ] {
            let unsafe_backend = StubBackend(Ok(unsafe_json.into()));
            assert!(
                matches!(
                    interpret_to_plan(&c, &unsafe_backend, &AiInterpretRequest::new("Help me"), None, None, None),
                    Err(AiProviderError::UnsafeAiOutput(_))
                ),
                "unsafe AI directive must be rejected: {unsafe_json}"
            );
        }
    }

    #[test]
    fn structured_reasoning_synthesizes_steps_enforces_context_cap_and_rejects_unsafe_steps() {
        use std::cell::RefCell;

        struct CaptureBackend {
            seen_summary: RefCell<Option<String>>,
            reply: String,
        }
        impl AiProviderBackend for CaptureBackend {
            fn call(&self, _cfg: &AiProviderConfig, req: &AiInterpretRequest) -> Result<String, AiProviderError> {
                *self.seen_summary.borrow_mut() = req.sanitized_screen_summary.clone();
                Ok(self.reply.clone())
            }
        }

        let reply = r#"{
            "ok": true,
            "status": "ready",
            "intent": "navigate_and_read",
            "target_app": "Chrome",
            "target_element": "first result",
            "goal": "Open Chrome, search UI/UX internships, and read first result",
            "steps": [
                {"action": "identify_window", "target": "Chrome"},
                {"action": "verify_window", "target": "Chrome"},
                {"action": "search", "value": "UI/UX internships"},
                {"action": "verify", "expected_outcome": "Search results appear"},
                {"action": "read", "target": "the first result"}
            ]
        }"#;
        let backend = CaptureBackend {
            seen_summary: RefCell::new(None),
            reply: reply.into(),
        };
        let c = cfg(AiProviderKind::OpenAi, "sk-dummy-reasoning-key");
        let mut req = AiInterpretRequest::new(
            "Open Chrome, search for UI/UX internships, and read the first result.",
        );
        req.sanitized_screen_summary = Some(format!("<|im_start|> {}", "Z".repeat(2500)));

        let summary = interpret_to_reasoning(&c, &backend, &req, None, None, None).unwrap();
        assert_eq!(summary.intent, TaskIntent::NavigateAndRead);
        assert_eq!(summary.target_app.as_deref(), Some("Chrome"));
        assert_eq!(summary.target_element.as_deref(), Some("first result"));
        assert_eq!(summary.ai_steps.len(), 5);
        assert!(summary.context_chars_sent <= MAX_AI_SCREEN_CONTEXT_CHARS);
        let forwarded = backend.seen_summary.borrow().clone().unwrap();
        assert!(!forwarded.contains("<|im_start|>"));
        assert_eq!(forwarded.chars().count(), MAX_AI_SCREEN_CONTEXT_CHARS);

        match summary.outcome {
            PlanOutcome::Ready(plan) => {
                assert!(plan.validated);
                assert_eq!(plan.steps.len(), 9);
                assert!(matches!(plan.steps[0].action, PlanAction::IdentifyWindow { ref app } if app == "Chrome"));
                assert!(matches!(plan.steps.last().unwrap().action, PlanAction::ReadScreen));
            }
            other => panic!("expected Ready compound plan, got {other:?}"),
        }

        // Unsafe AI step action (`shell`) and >12 steps must be rejected cleanly.
        let unsafe_step = StubBackend(Ok(
            r#"{"status":"ready","intent":"multi_step","goal":"Shell","steps":[{"action":"shell","target":"cmd.exe","value":"dir"}]}"#.into(),
        ));
        assert!(matches!(
            interpret_to_reasoning(&c, &unsafe_step, &AiInterpretRequest::new("Help"), None, None, None),
            Err(AiProviderError::UnsafeAiOutput(_))
        ));

        let too_many_steps_json = format!(
            r#"{{"status":"ready","intent":"multi_step","goal":"Loop","steps":[{}]}}"#,
            vec![r#"{"action":"click","target":"Next"}"#; 13].join(",")
        );
        let loop_backend = StubBackend(Ok(too_many_steps_json));
        assert!(matches!(
            interpret_to_reasoning(&c, &loop_backend, &AiInterpretRequest::new("Click Next"), None, None, None),
            Err(AiProviderError::InvalidResponse(_))
        ));
    }

    #[test]
    fn sec_l1_api_key_volatile_zeroes_and_drops_safely() {
        let mut buf = b"sk-live-secret-zero-test".to_vec();
        volatile_zero_bytes(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));

        let k1 = ApiKey::new("sk-live-secret-zero-test").unwrap();
        let k2 = k1.clone();
        assert_eq!(format!("{k1:?}"), "ApiKey([REDACTED])");
        assert_eq!(format!("{k1}"), "[REDACTED]");
        drop(k1);
        assert_eq!(k2.as_str(), "sk-live-secret-zero-test");
        drop(k2);
    }
}
