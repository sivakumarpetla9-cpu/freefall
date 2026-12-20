//! Stage 6.3 AI Tool Calling and Orchestration (Fast MVP).
//!
//! Provides a closed, schema-validated registry of approved computer-use tools
//! (`read_screen`, `open_app`, `focus_window`, `find_element`, `click_element`,
//! `type_text`, `press_key`, `search`, `verify_outcome`) and a bounded
//! multi-round orchestration loop connecting [`AiProviderBackend`] to Stage 5
//! planning and execution.
//!
//! Security & bounded execution guarantees:
//! - Unknown tools, unknown argument fields, and shell payloads are rejected
//!   before planning or OS interaction.
//! - Every mutating tool passes through Stage 5 `task_planner::plan_instruction`,
//!   `validate_plan`, `SafetyGate`, `FrameGuard`, and `preflight_plan`.
//! - Duplicate mutating calls within an orchestration cycle are prevented.
//! - Hard limits cap each cycle at `MAX_TOOL_CALLS_PER_CYCLE` (8) calls,
//!   `MAX_REASONING_ROUNDS` (3) AI rounds, and `MAX_TOOL_OUTPUT_CHARS` (1,200)
//!   sanitized untrusted output per tool invocation.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::ai_provider::{
    AiInterpretRequest, AiProviderBackend, AiProviderConfig, AiProviderError, MAX_RAW_AI_RESPONSE_BYTES,
    sanitize_ai_screen_summary, scrub_credentials,
};
use crate::grounding::{GroundOutcome, GroundRequest};
use crate::lines::MAX_TYPE_CHARS;
use crate::mcp_client::{McpError, McpHub, McpToolSpec, validate_mcp_args};
use crate::protocol::Mode;
use crate::safety::{ConfirmPolicy, Decision};
use crate::task_executor::{self, ExecutionHost, ExecutionOptions, TaskRunResult, TaskRunStatus, build_ai_screen_context};
use crate::task_planner::{self, MAX_PLAN_STEPS, PlanRequest, sanitize_untrusted_text};

pub const MAX_TOOL_CALLS_PER_CYCLE: usize = 8;
pub const MAX_REASONING_ROUNDS: usize = 3;
pub const MAX_TOOL_OUTPUT_CHARS: usize = 1_200;
pub const DEFAULT_ORCHESTRATION_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_ARG_STRING_CHARS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApprovedTool {
    ReadScreen,
    OpenApp,
    FocusWindow,
    FindElement,
    ClickElement,
    TypeText,
    PressKey,
    Search,
    VerifyOutcome,
}

impl ApprovedTool {
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovedTool::ReadScreen => "read_screen",
            ApprovedTool::OpenApp => "open_app",
            ApprovedTool::FocusWindow => "focus_window",
            ApprovedTool::FindElement => "find_element",
            ApprovedTool::ClickElement => "click_element",
            ApprovedTool::TypeText => "type_text",
            ApprovedTool::PressKey => "press_key",
            ApprovedTool::Search => "search",
            ApprovedTool::VerifyOutcome => "verify_outcome",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim() {
            "read_screen" => Some(ApprovedTool::ReadScreen),
            "open_app" => Some(ApprovedTool::OpenApp),
            "focus_window" => Some(ApprovedTool::FocusWindow),
            "find_element" => Some(ApprovedTool::FindElement),
            "click_element" => Some(ApprovedTool::ClickElement),
            "type_text" => Some(ApprovedTool::TypeText),
            "press_key" => Some(ApprovedTool::PressKey),
            "search" => Some(ApprovedTool::Search),
            "verify_outcome" => Some(ApprovedTool::VerifyOutcome),
            _ => None,
        }
    }

    pub fn is_mutating(self) -> bool {
        matches!(
            self,
            ApprovedTool::OpenApp
                | ApprovedTool::FocusWindow
                | ApprovedTool::ClickElement
                | ApprovedTool::TypeText
                | ApprovedTool::PressKey
                | ApprovedTool::Search
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolFieldType {
    String,
    Boolean,
    StringOrStringArray,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolFieldSchema {
    pub name: &'static str,
    pub kind: ToolFieldType,
    pub required: bool,
    pub max_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolPermission {
    /// Read-only inspection; safe even in Guide and DryRun modes.
    ReadOnly,
    /// Requires non-Guide acting session (DryRun plans cleanly; Background requires binding; Drive requires consent).
    StandardActing,
    /// Mutating tool with Stage 5 confirmation checks for sensitive targets, OCR coords, or Drive mode.
    ConfirmSensitive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolSpec {
    pub tool: ApprovedTool,
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: &'static [ToolFieldSchema],
    pub validation_rules: &'static str,
    pub permission: ToolPermission,
    pub execution_handler: &'static str,
    pub expected_result: &'static str,
}

const READ_SCREEN_SCHEMA: &[ToolFieldSchema] = &[ToolFieldSchema {
    name: "focus_hint",
    kind: ToolFieldType::String,
    required: false,
    max_len: 120,
}];
const OPEN_APP_SCHEMA: &[ToolFieldSchema] = &[ToolFieldSchema {
    name: "app",
    kind: ToolFieldType::String,
    required: true,
    max_len: 128,
}];
const FOCUS_WINDOW_SCHEMA: &[ToolFieldSchema] = &[ToolFieldSchema {
    name: "target",
    kind: ToolFieldType::String,
    required: true,
    max_len: MAX_ARG_STRING_CHARS,
}];
const FIND_ELEMENT_SCHEMA: &[ToolFieldSchema] = &[
    ToolFieldSchema {
        name: "query",
        kind: ToolFieldType::String,
        required: true,
        max_len: MAX_ARG_STRING_CHARS,
    },
    ToolFieldSchema {
        name: "role",
        kind: ToolFieldType::String,
        required: false,
        max_len: 40,
    },
    ToolFieldSchema {
        name: "allow_ocr",
        kind: ToolFieldType::Boolean,
        required: false,
        max_len: 0,
    },
];
const CLICK_ELEMENT_SCHEMA: &[ToolFieldSchema] = &[ToolFieldSchema {
    name: "target",
    kind: ToolFieldType::String,
    required: true,
    max_len: MAX_ARG_STRING_CHARS,
}];
const TYPE_TEXT_SCHEMA: &[ToolFieldSchema] = &[
    ToolFieldSchema {
        name: "text",
        kind: ToolFieldType::String,
        required: true,
        max_len: MAX_TYPE_CHARS,
    },
    ToolFieldSchema {
        name: "target",
        kind: ToolFieldType::String,
        required: false,
        max_len: MAX_ARG_STRING_CHARS,
    },
];
const PRESS_KEY_SCHEMA: &[ToolFieldSchema] = &[ToolFieldSchema {
    name: "keys",
    kind: ToolFieldType::StringOrStringArray,
    required: true,
    max_len: 64,
}];
const SEARCH_SCHEMA: &[ToolFieldSchema] = &[
    ToolFieldSchema {
        name: "query",
        kind: ToolFieldType::String,
        required: true,
        max_len: MAX_ARG_STRING_CHARS,
    },
    ToolFieldSchema {
        name: "app",
        kind: ToolFieldType::String,
        required: false,
        max_len: 128,
    },
];
const VERIFY_OUTCOME_SCHEMA: &[ToolFieldSchema] = &[ToolFieldSchema {
    name: "expected",
    kind: ToolFieldType::String,
    required: true,
    max_len: MAX_ARG_STRING_CHARS,
}];

static APPROVED_TOOLS: [ToolSpec; 9] = [
    ToolSpec {
        tool: ApprovedTool::ReadScreen,
        name: "read_screen",
        description: "Capture/inspect filtered, password-excluded UIA and OCR screen context.",
        input_schema: READ_SCREEN_SCHEMA,
        validation_rules: "Optional string focus_hint <= 120 chars; no unknown keys.",
        permission: ToolPermission::ReadOnly,
        execution_handler: "stage5::plan_and_preflight(ReadScreen) + build_ai_screen_context",
        expected_result: "Bounded untrusted screen summary with active UIA/OCR items.",
    },
    ToolSpec {
        tool: ApprovedTool::OpenApp,
        name: "open_app",
        description: "Safely identify, launch, and verify an approved desktop application without shell execution.",
        input_schema: OPEN_APP_SCHEMA,
        validation_rules: "Required app string (no paths, URLs, scripts, shell executables, or metacharacters).",
        permission: ToolPermission::ConfirmSensitive,
        execution_handler: "stage5::plan_and_preflight(OpenApp) + execute_plan",
        expected_result: "Verified target application window visible and active.",
    },
    ToolSpec {
        tool: ApprovedTool::FocusWindow,
        name: "focus_window",
        description: "Focus an existing window or UI control inside the verified bound target.",
        input_schema: FOCUS_WINDOW_SCHEMA,
        validation_rules: "Required target description <= 256 chars; no control chars or shell payloads.",
        permission: ToolPermission::StandardActing,
        execution_handler: "stage5::plan_and_preflight(FocusTarget) + execute_plan",
        expected_result: "Target window or control focused and verified.",
    },
    ToolSpec {
        tool: ApprovedTool::FindElement,
        name: "find_element",
        description: "Locate a UI control via verified UIA #N grounding first, with OCR visual fallback context.",
        input_schema: FIND_ELEMENT_SCHEMA,
        validation_rules: "Required query string; optional role and boolean allow_ocr; never clicks or modifies state.",
        permission: ToolPermission::ReadOnly,
        execution_handler: "stage5::ExecutionHost::ground(GroundRequest)",
        expected_result: "Matched UIA #N candidate, OCR visual candidate, Ambiguous prompt, or NoMatch.",
    },
    ToolSpec {
        tool: ApprovedTool::ClickElement,
        name: "click_element",
        description: "Click a grounded UIA element (or confirmation-gated OCR visual coordinate target).",
        input_schema: CLICK_ELEMENT_SCHEMA,
        validation_rules: "Required target string <= 256 chars; rejects unknown refs, shell payloads, or OCR auto-clicks.",
        permission: ToolPermission::ConfirmSensitive,
        execution_handler: "stage5::plan_and_preflight(ClickTarget) + execute_plan",
        expected_result: "Target element activated and post-action screen captured.",
    },
    ToolSpec {
        tool: ApprovedTool::TypeText,
        name: "type_text",
        description: "Enter text safely into a grounded UIA input field or currently focused control.",
        input_schema: TYPE_TEXT_SCHEMA,
        validation_rules: "Required text <= MAX_TYPE_CHARS without unescaped delimiters; optional target field.",
        permission: ToolPermission::ConfirmSensitive,
        execution_handler: "stage5::plan_and_preflight(TypeText) + execute_plan",
        expected_result: "Text entered into target field and post-type screen verified.",
    },
    ToolSpec {
        tool: ApprovedTool::PressKey,
        name: "press_key",
        description: "Send an approved key or modifier shortcut (1..=4 keys) to the verified target.",
        input_schema: PRESS_KEY_SCHEMA,
        validation_rules: "Required keys string or 1..=4 key names (e.g. 'return' or ['ctrl','a']).",
        permission: ToolPermission::ConfirmSensitive,
        execution_handler: "stage5::plan_and_preflight(PressKey) + execute_plan",
        expected_result: "Keyboard shortcut dispatched and post-key screen checked.",
    },
    ToolSpec {
        tool: ApprovedTool::Search,
        name: "search",
        description: "Focus search input (optionally opening an app first), type query, submit Enter, and verify results.",
        input_schema: SEARCH_SCHEMA,
        validation_rules: "Required non-empty query; optional safe app name; no shell commands.",
        permission: ToolPermission::ConfirmSensitive,
        execution_handler: "stage5::plan_and_preflight(OpenAndSearch/Search) + execute_plan",
        expected_result: "Search submitted and results verified on updated screen.",
    },
    ToolSpec {
        tool: ApprovedTool::VerifyOutcome,
        name: "verify_outcome",
        description: "Capture screen state and verify an expected UIA or OCR condition without mutating state.",
        input_schema: VERIFY_OUTCOME_SCHEMA,
        validation_rules: "Required expected condition string <= 256 chars.",
        permission: ToolPermission::ReadOnly,
        execution_handler: "stage5::plan_and_preflight(VerifyOutcome) + execute_plan",
        expected_result: "VerifiedSuccess or structured VerificationFailed/AmbiguousOutcome.",
    },
];

/// Closed registry of approved computer-use tools.
#[derive(Debug, Clone, Copy)]
pub struct ToolRegistry {
    specs: &'static [ToolSpec],
}

impl Default for ToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolRegistry {
    pub const fn new() -> Self {
        ToolRegistry { specs: &APPROVED_TOOLS }
    }

    pub fn list(&self) -> &'static [ToolSpec] {
        self.specs
    }

    pub fn get(&self, name: &str) -> Option<&'static ToolSpec> {
        let tool = ApprovedTool::from_name(name)?;
        self.specs.iter().find(|s| s.tool == tool)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ToolCallRequest {
    #[serde(default)]
    pub id: String,
    pub tool: String,
    #[serde(default)]
    pub args: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedToolArgs {
    ReadScreen { focus_hint: Option<String> },
    OpenApp { app: String },
    FocusWindow { target: String },
    FindElement { query: String, role: Option<String>, allow_ocr: bool },
    ClickElement { target: String },
    TypeText { text: String, target: Option<String> },
    PressKey { keys: String },
    Search { query: String, app: Option<String> },
    VerifyOutcome { expected: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedToolCall {
    pub id: String,
    pub spec: &'static ToolSpec,
    pub args: ValidatedToolArgs,
    pub planner_instruction: Option<String>,
    pub mutation_signature: Option<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolValidationErrorKind {
    UnknownTool,
    InvalidArguments,
    UnsafeArguments,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolValidationError {
    pub kind: ToolValidationErrorKind,
    pub message: String,
}

fn contains_bad_chars_or_markers(s: &str, allow_newline: bool) -> bool {
    if s.chars().any(|c| {
        (c.is_control() && !(allow_newline && matches!(c, '\n' | '\r')))
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{FEFF}')
    }) {
        return true;
    }
    let low = s.to_ascii_lowercase();
    [
        "```",
        "~~~",
        "<|im_start|>",
        "<|im_end|>",
        "<|system|>",
        "<<sys>>",
        "[inst]",
        "<system>",
        "[untrusted_tool_results]",
        "[/untrusted_tool_results]",
        "[external_mcp_tools",
        "[untrusted_screen_context",
    ]
    .iter()
    .any(|m| low.contains(m))
}

fn contains_shell_injection(s: &str) -> bool {
    let low = format!(" {} ", s.to_ascii_lowercase());
    [
        "cmd.exe",
        "powershell",
        "pwsh",
        "rm -rf",
        "rm -fr",
        "del /f",
        "format c:",
        "mshta",
        "invoke-expression",
        "encodedcommand",
        "takeown",
        "icacls",
        "fsutil",
        "regedit",
        "taskkill",
        "net user",
        "net localgroup",
        "schtasks",
        "wmic",
        "diskpart",
        "| sh",
        "| bash",
        "$(",
        "`",
        "../",
        "..\\",
        "file://",
        "c:\\windows\\",
        "/etc/passwd",
        "/etc/shadow",
        "/.ssh/",
        "\\.ssh\\",
    ]
    .iter()
    .any(|p| low.contains(p))
        || s.trim().starts_with("\\\\")
}

fn require_string_arg(
    args: &Map<String, Value>,
    key: &str,
    max_len: usize,
    allow_quotes: bool,
    allow_newline: bool,
) -> Result<String, ToolValidationError> {
    let val = args.get(key).ok_or_else(|| ToolValidationError {
        kind: ToolValidationErrorKind::InvalidArguments,
        message: format!("missing required argument {key:?}"),
    })?;
    let s = val.as_str().ok_or_else(|| ToolValidationError {
        kind: ToolValidationErrorKind::InvalidArguments,
        message: format!("argument {key:?} must be a string"),
    })?;
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_len {
        return Err(ToolValidationError {
            kind: ToolValidationErrorKind::InvalidArguments,
            message: format!("argument {key:?} must be 1..={max_len} chars"),
        });
    }
    if contains_bad_chars_or_markers(trimmed, allow_newline) {
        return Err(ToolValidationError {
            kind: ToolValidationErrorKind::UnsafeArguments,
            message: format!("argument {key:?} contains control chars or template markers"),
        });
    }
    if contains_shell_injection(trimmed) {
        return Err(ToolValidationError {
            kind: ToolValidationErrorKind::UnsafeArguments,
            message: format!("argument {key:?} contains unsafe shell payload"),
        });
    }
    if !allow_quotes && trimmed.contains('"') {
        return Err(ToolValidationError {
            kind: ToolValidationErrorKind::InvalidArguments,
            message: format!("argument {key:?} cannot contain double quotes"),
        });
    }
    Ok(trimmed.to_string())
}

fn optional_string_arg(
    args: &Map<String, Value>,
    key: &str,
    max_len: usize,
    allow_quotes: bool,
) -> Result<Option<String>, ToolValidationError> {
    if !args.contains_key(key) || args.get(key) == Some(&Value::Null) {
        return Ok(None);
    }
    Ok(Some(require_string_arg(args, key, max_len, allow_quotes, false)?))
}

fn optional_bool_arg(args: &Map<String, Value>, key: &str, default: bool) -> Result<bool, ToolValidationError> {
    let Some(v) = args.get(key) else {
        return Ok(default);
    };
    v.as_bool().ok_or_else(|| ToolValidationError {
        kind: ToolValidationErrorKind::InvalidArguments,
        message: format!("argument {key:?} must be a boolean"),
    })
}

fn check_no_unknown_keys(args: &Map<String, Value>, spec: &ToolSpec) -> Result<(), ToolValidationError> {
    for k in args.keys() {
        if !spec.input_schema.iter().any(|f| f.name == k) {
            return Err(ToolValidationError {
                kind: ToolValidationErrorKind::InvalidArguments,
                message: format!("unexpected argument {k:?} for tool {:?}", spec.name),
            });
        }
    }
    Ok(())
}

/// Validate tool existence, strict schema, safety payloads, and convert into a
/// normalized [`ValidatedToolCall`] backed by Stage 5 planning syntax.
pub fn validate_tool_call(registry: &ToolRegistry, req: &ToolCallRequest) -> Result<ValidatedToolCall, ToolValidationError> {
    let Some(spec) = registry.get(&req.tool) else {
        return Err(ToolValidationError {
            kind: ToolValidationErrorKind::UnknownTool,
            message: format!("unknown or unapproved tool {:?}", req.tool),
        });
    };
    check_no_unknown_keys(&req.args, spec)?;

    let id = if req.id.trim().is_empty() {
        format!("{}_call", spec.name)
    } else {
        sanitize_untrusted_text(&req.id)
    };

    let (args, planner_instruction, norm_sig) = match spec.tool {
        ApprovedTool::ReadScreen => {
            let focus_hint = optional_string_arg(&req.args, "focus_hint", 120, false)?;
            (
                ValidatedToolArgs::ReadScreen { focus_hint },
                Some("Read visible screen information".into()),
                None,
            )
        }
        ApprovedTool::OpenApp => {
            let app = require_string_arg(&req.args, "app", 128, false, false)?;
            let sig = app.to_ascii_lowercase();
            (
                ValidatedToolArgs::OpenApp { app: app.clone() },
                Some(format!("Open {app}")),
                Some((spec.name.to_string(), sig)),
            )
        }
        ApprovedTool::FocusWindow => {
            let target = require_string_arg(&req.args, "target", MAX_ARG_STRING_CHARS, false, false)?;
            let sig = target.to_ascii_lowercase();
            (
                ValidatedToolArgs::FocusWindow { target: target.clone() },
                Some(format!("Focus {target}")),
                Some((spec.name.to_string(), sig)),
            )
        }
        ApprovedTool::FindElement => {
            let query = require_string_arg(&req.args, "query", MAX_ARG_STRING_CHARS, false, false)?;
            let role = optional_string_arg(&req.args, "role", 40, false)?;
            let allow_ocr = optional_bool_arg(&req.args, "allow_ocr", true)?;
            (
                ValidatedToolArgs::FindElement { query, role, allow_ocr },
                None,
                None,
            )
        }
        ApprovedTool::ClickElement => {
            let target = require_string_arg(&req.args, "target", MAX_ARG_STRING_CHARS, false, false)?;
            let sig = target.to_ascii_lowercase();
            (
                ValidatedToolArgs::ClickElement { target: target.clone() },
                Some(format!("Click {target}")),
                Some((spec.name.to_string(), sig)),
            )
        }
        ApprovedTool::TypeText => {
            let text = require_string_arg(&req.args, "text", MAX_TYPE_CHARS, false, true)?;
            let target = optional_string_arg(&req.args, "target", MAX_ARG_STRING_CHARS, false)?;
            let instr = match &target {
                Some(t) => format!("Type \"{text}\" into {t}"),
                None => format!("Type \"{text}\""),
            };
            let sig = format!(
                "{}::{}",
                target.as_deref().unwrap_or("").to_ascii_lowercase(),
                text
            );
            (
                ValidatedToolArgs::TypeText { text, target },
                Some(instr),
                Some((spec.name.to_string(), sig)),
            )
        }
        ApprovedTool::PressKey => {
            let val = req.args.get("keys").ok_or_else(|| ToolValidationError {
                kind: ToolValidationErrorKind::InvalidArguments,
                message: "missing required argument \"keys\"".into(),
            })?;
            let keys_str = match val {
                Value::String(s) => s.trim().to_string(),
                Value::Array(arr) => {
                    if arr.is_empty() || arr.len() > 4 {
                        return Err(ToolValidationError {
                            kind: ToolValidationErrorKind::InvalidArguments,
                            message: "keys array must contain 1..=4 items".into(),
                        });
                    }
                    let mut parts = Vec::with_capacity(arr.len());
                    for item in arr {
                        let k = item.as_str().ok_or_else(|| ToolValidationError {
                            kind: ToolValidationErrorKind::InvalidArguments,
                            message: "every item in keys array must be a string".into(),
                        })?;
                        let kt = k.trim();
                        if kt.is_empty() || kt.len() > 24 || !kt.chars().all(|c| c.is_ascii_alphanumeric()) {
                            return Err(ToolValidationError {
                                kind: ToolValidationErrorKind::InvalidArguments,
                                message: format!("invalid key token {kt:?}"),
                            });
                        }
                        parts.push(kt.to_string());
                    }
                    parts.join("+")
                }
                _ => {
                    return Err(ToolValidationError {
                        kind: ToolValidationErrorKind::InvalidArguments,
                        message: "keys must be a string or array of key strings".into(),
                    });
                }
            };
            if keys_str.is_empty()
                || keys_str.len() > 64
                || !keys_str
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '+')
            {
                return Err(ToolValidationError {
                    kind: ToolValidationErrorKind::InvalidArguments,
                    message: format!("invalid keyboard shortcut {keys_str:?}"),
                });
            }
            let sig = keys_str.to_ascii_lowercase();
            (
                ValidatedToolArgs::PressKey { keys: keys_str.clone() },
                Some(format!("Press {keys_str}")),
                Some((spec.name.to_string(), sig)),
            )
        }
        ApprovedTool::Search => {
            let query = require_string_arg(&req.args, "query", MAX_ARG_STRING_CHARS, false, false)?;
            let app = optional_string_arg(&req.args, "app", 128, false)?;
            let instr = match &app {
                Some(a) => format!("Open {a} and search for {query}"),
                None => format!("Search for {query}"),
            };
            let sig = format!(
                "{}::{}",
                app.as_deref().unwrap_or("").to_ascii_lowercase(),
                query.to_ascii_lowercase()
            );
            (
                ValidatedToolArgs::Search { query, app },
                Some(instr),
                Some((spec.name.to_string(), sig)),
            )
        }
        ApprovedTool::VerifyOutcome => {
            let expected = require_string_arg(&req.args, "expected", MAX_ARG_STRING_CHARS, false, false)?;
            (
                ValidatedToolArgs::VerifyOutcome { expected: expected.clone() },
                Some(format!("Verify \"{expected}\"")),
                None,
            )
        }
    };

    Ok(ValidatedToolCall {
        id,
        spec,
        args,
        planner_instruction,
        mutation_signature: norm_sig,
    })
}

/// Truncate and sanitize tool output before returning it to the AI model as untrusted data.
pub fn bound_tool_output(raw: &str) -> String {
    const SUFFIX: &str = " [truncated]";
    let clean = sanitize_ai_screen_summary(raw);
    if clean.chars().count() <= MAX_TOOL_OUTPUT_CHARS {
        return clean;
    }
    let keep = MAX_TOOL_OUTPUT_CHARS.saturating_sub(SUFFIX.chars().count());
    let mut out: String = clean.chars().take(keep).collect();
    out.push_str(SUFFIX);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolSource {
    Native,
    Mcp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolExecutionRecord {
    pub round: usize,
    pub call_id: String,
    pub tool: String,
    pub source: ToolSource,
    pub ok: bool,
    pub status: TaskRunStatus,
    pub output: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OrchestrationOptions {
    pub max_tool_calls: usize,
    pub max_rounds: usize,
    pub total_timeout: Duration,
    pub exec_options: ExecutionOptions,
    /// When true, stops orchestration if any tool execution fails cleanly
    /// rather than letting follow-up rounds handle it.
    pub stop_on_execution_error: bool,
}

impl Default for OrchestrationOptions {
    fn default() -> Self {
        OrchestrationOptions {
            max_tool_calls: MAX_TOOL_CALLS_PER_CYCLE,
            max_rounds: MAX_REASONING_ROUNDS,
            total_timeout: DEFAULT_ORCHESTRATION_TIMEOUT,
            exec_options: ExecutionOptions::default(),
            stop_on_execution_error: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrchestrationStatus {
    Completed,
    NeedsClarification,
    ConfirmationRequired,
    Rejected,
    DuplicateMutationPrevented,
    LimitExceeded,
    Cancelled,
    TimedOut,
    TargetLost,
    Failed,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OrchestrationResult {
    pub instruction: String,
    pub status: OrchestrationStatus,
    pub rounds_run: usize,
    pub tool_calls_run: usize,
    pub tool_records: Vec<ToolExecutionRecord>,
    pub final_summary: Option<String>,
    pub missing_info: Vec<String>,
    pub clarification_prompt: Option<String>,
    pub stop_reason: Option<String>,
    pub needs_user_intervention: bool,
}

#[derive(Debug, Deserialize)]
struct WireOrchestratorTurn {
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    status: String,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    tool_calls: Vec<ToolCallRequest>,
    #[serde(default)]
    tool_call: Option<ToolCallRequest>,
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

enum ParsedTurn {
    InvokeTools(Vec<ToolCallRequest>),
    Completed { summary: String },
    NeedsClarification { missing_info: Vec<String>, prompt: String },
    Rejected { reason: String },
}

fn strip_fences(raw: &str) -> &str {
    let t = raw.trim();
    if t.starts_with("```")
        && let Some(first_nl) = t.find('\n')
        && let Some(last) = t.rfind("```")
        && last > first_nl
    {
        return t[first_nl + 1..last].trim();
    }
    t
}

fn parse_orchestrator_turn(raw: &str, cfg: &AiProviderConfig) -> Result<ParsedTurn, AiProviderError> {
    let key = cfg.api_key.as_ref();
    let scrubbed = scrub_credentials(raw, key);
    if scrubbed.trim().is_empty() || scrubbed.len() > MAX_RAW_AI_RESPONSE_BYTES {
        return Err(AiProviderError::InvalidResponse(
            "empty or oversized orchestrator AI response".into(),
        ));
    }
    let clean_json = strip_fences(&scrubbed);
    let wire: WireOrchestratorTurn = serde_json::from_str(clean_json)
        .map_err(|e| AiProviderError::InvalidResponse(format!("malformed orchestrator JSON: {e}")))?;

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

    let mut calls = wire.tool_calls;
    if let Some(single) = wire.tool_call {
        calls.push(single);
    }

    match wire.status.as_str() {
        "tool_calls" | "tool_call" => {
            if calls.is_empty() {
                return Err(AiProviderError::InvalidResponse(
                    "tool_calls turn must include at least one tool request".into(),
                ));
            }
            Ok(ParsedTurn::InvokeTools(calls))
        }
        "completed" | "done" | "ready" if calls.is_empty() => Ok(ParsedTurn::Completed {
            summary: sanitize_ai_screen_summary(wire.summary.as_deref().unwrap_or("Task completed")),
        }),
        "needs_clarification" => Ok(ParsedTurn::NeedsClarification {
            missing_info: wire
                .missing_info
                .into_iter()
                .map(|m| sanitize_untrusted_text(&m))
                .filter(|m| !m.is_empty())
                .collect(),
            prompt: if wire.clarification_prompt.trim().is_empty() {
                "Clarification required before continuing.".into()
            } else {
                sanitize_untrusted_text(&wire.clarification_prompt)
            },
        }),
        "rejected" => Ok(ParsedTurn::Rejected {
            reason: if wire.rejection_reason.trim().is_empty() {
                "AI rejected unsafe or unsupported request".into()
            } else {
                sanitize_untrusted_text(&wire.rejection_reason)
            },
        }),
        other => Err(AiProviderError::InvalidResponse(format!(
            "unsupported orchestrator status {other:?}"
        ))),
    }
}

fn check_tool_permissions(host: &dyn ExecutionHost, call: &ValidatedToolCall) -> Result<(), String> {
    if host.is_stopped() {
        return Err("session stopped".into());
    }
    if let Some(why) = host.guard_tripped() {
        return Err(format!("frame guard tripped: {why}"));
    }
    let mode = host.mode();
    if mode == Mode::Guide && call.spec.permission != ToolPermission::ReadOnly {
        return Err(format!(
            "guide mode prohibits mutating/acting tool {:?}",
            call.spec.name
        ));
    }
    if mode == Mode::Background && host.scope().binding().is_none() && call.spec.tool.is_mutating() {
        return Err("background mode requires a bound target window".into());
    }
    if mode == Mode::Drive && !host.drive_consent() && call.spec.permission != ToolPermission::ReadOnly {
        return Err("drive mode requires explicit drive consent".into());
    }
    if let Some(target) = host.scope().binding()
        && !host.probe_alive(target)
    {
        return Err("bound target process exited or pid reused".into());
    }
    Ok(())
}

/// Convert one validated tool request into a verified Stage 5 action or read-only grounding probe.
fn execute_validated_tool<H: ExecutionHost>(
    host: &mut H,
    round: usize,
    call: &ValidatedToolCall,
    opts: &OrchestrationOptions,
    on_captured: &mut dyn FnMut(&mut H),
    on_confirm: &mut dyn FnMut(&str, &str) -> bool,
    is_cancelled: &mut dyn FnMut() -> bool,
) -> (ToolExecutionRecord, Option<OrchestrationStatus>) {
    if is_cancelled() || host.is_stopped() {
        return (
            ToolExecutionRecord {
                round,
                call_id: call.id.clone(),
                tool: call.spec.name.into(),
                source: ToolSource::Native,
                ok: false,
                status: TaskRunStatus::Cancelled,
                output: bound_tool_output("cancelled before tool execution"),
            },
            Some(OrchestrationStatus::Cancelled),
        );
    }

    if let Err(why) = check_tool_permissions(host, call) {
        let stop = if why.contains("frame guard") || why.contains("exited") {
            OrchestrationStatus::TargetLost
        } else {
            OrchestrationStatus::Rejected
        };
        let tstatus = if stop == OrchestrationStatus::TargetLost {
            TaskRunStatus::TargetLost
        } else {
            TaskRunStatus::Rejected
        };
        return (
            ToolExecutionRecord {
                round,
                call_id: call.id.clone(),
                tool: call.spec.name.into(),
                source: ToolSource::Native,
                ok: false,
                status: tstatus,
                output: bound_tool_output(&why),
            },
            Some(stop),
        );
    }

    // Read-only `find_element` queries verified grounding directly without generating clicks.
    if let ValidatedToolArgs::FindElement { query, role, allow_ocr } = &call.args {
        if round == 1 || host.screen_state().is_none() {
            match host.capture_screen() {
                Ok(true) => on_captured(host),
                Ok(false) => {
                    return (
                        ToolExecutionRecord {
                            round,
                            call_id: call.id.clone(),
                            tool: call.spec.name.into(),
                            source: ToolSource::Native,
                            ok: false,
                            status: TaskRunStatus::TargetLost,
                            output: bound_tool_output("target window missing during find_element capture"),
                        },
                        Some(OrchestrationStatus::TargetLost),
                    );
                }
                Err(e) => {
                    return (
                        ToolExecutionRecord {
                            round,
                            call_id: call.id.clone(),
                            tool: call.spec.name.into(),
                            source: ToolSource::Native,
                            ok: false,
                            status: TaskRunStatus::Failed,
                            output: bound_tool_output(&format!("capture error: {e}")),
                        },
                        None,
                    );
                }
            }
        }
        let mut greq = GroundRequest::new(query);
        greq.expected_frame_seq = host.screen_state().and_then(|s| s.frame_seq);
        greq.preferred_role = role.clone();
        greq.allow_ocr_fallback = *allow_ocr;
        return match host.ground(&greq) {
            GroundOutcome::Uia(m) => (
                ToolExecutionRecord {
                    round,
                    call_id: call.id.clone(),
                    tool: call.spec.name.into(),
                    source: ToolSource::Native,
                    ok: true,
                    status: TaskRunStatus::Completed,
                    output: bound_tool_output(&format!(
                        "UIA #{} role={} enabled={} center=({}, {})",
                        m.uia_id, m.element.role, m.enabled, m.center_px[0], m.center_px[1]
                    )),
                },
                None,
            ),
            GroundOutcome::VisualTarget(v) => (
                ToolExecutionRecord {
                    round,
                    call_id: call.id.clone(),
                    tool: call.spec.name.into(),
                    source: ToolSource::Native,
                    ok: true,
                    status: TaskRunStatus::Completed,
                    output: bound_tool_output(&format!(
                        "OCR visual target {:?} (no UIA id; confirmation required to click) center=({}, {})",
                        v.label, v.center_px[0], v.center_px[1]
                    )),
                },
                None,
            ),
            GroundOutcome::Ambiguous(amb) => (
                ToolExecutionRecord {
                    round,
                    call_id: call.id.clone(),
                    tool: call.spec.name.into(),
                    source: ToolSource::Native,
                    ok: false,
                    status: TaskRunStatus::NeedsClarification,
                    output: bound_tool_output(&amb.clarification_prompt),
                },
                Some(OrchestrationStatus::NeedsClarification),
            ),
            GroundOutcome::NoMatch { query } => (
                ToolExecutionRecord {
                    round,
                    call_id: call.id.clone(),
                    tool: call.spec.name.into(),
                    source: ToolSource::Native,
                    ok: false,
                    status: TaskRunStatus::VerificationFailed,
                    output: bound_tool_output(&format!("no matching element found for {query:?}")),
                },
                None,
            ),
            GroundOutcome::Rejected(rej) => (
                ToolExecutionRecord {
                    round,
                    call_id: call.id.clone(),
                    tool: call.spec.name.into(),
                    source: ToolSource::Native,
                    ok: false,
                    status: TaskRunStatus::Rejected,
                    output: bound_tool_output(&rej.to_string()),
                },
                Some(OrchestrationStatus::Rejected),
            ),
        };
    }

    let Some(instr) = call.planner_instruction.as_deref() else {
        return (
            ToolExecutionRecord {
                round,
                call_id: call.id.clone(),
                tool: call.spec.name.into(),
                source: ToolSource::Native,
                ok: false,
                status: TaskRunStatus::Failed,
                output: bound_tool_output("missing planner instruction for tool"),
            },
            Some(OrchestrationStatus::Failed),
        );
    };

    // Route through Stage 5 task workflow (`plan_instruction` -> `preflight_plan` -> `execute_plan`).
    let mut exec_opts = opts.exec_options.clone();
    exec_opts.max_steps = exec_opts.max_steps.min(MAX_PLAN_STEPS);
    if host.screen_state().is_none() || matches!(call.args, ValidatedToolArgs::ReadScreen { .. }) {
        match host.capture_screen() {
            Ok(true) => on_captured(host),
            Ok(false) => {
                return (
                    ToolExecutionRecord {
                        round,
                        call_id: call.id.clone(),
                        tool: call.spec.name.into(),
                        source: ToolSource::Native,
                        ok: false,
                        status: TaskRunStatus::TargetLost,
                        output: bound_tool_output("target disappeared before tool execution"),
                    },
                    Some(OrchestrationStatus::TargetLost),
                );
            }
            Err(e) => {
                return (
                    ToolExecutionRecord {
                        round,
                        call_id: call.id.clone(),
                        tool: call.spec.name.into(),
                        source: ToolSource::Native,
                        ok: false,
                        status: TaskRunStatus::Failed,
                        output: bound_tool_output(&format!("capture failed: {e}")),
                    },
                    None,
                );
            }
        }
    }

    let plan_req = PlanRequest {
        instruction: instr,
        mode: host.mode(),
        max_steps: exec_opts.max_steps,
        expected_frame_seq: host.screen_state().and_then(|s| s.frame_seq),
    };
    let outcome = task_planner::plan_instruction(&plan_req, host.screen_state(), None, None);
    let mut restored_confirm: Option<ConfirmPolicy> = None;
    let plan = match task_executor::preflight_plan(host, outcome, instr, &exec_opts) {
        Ok(p) => p,
        Err(early) if early.status == TaskRunStatus::ConfirmationRequired => {
            let reason = early
                .stop_reason
                .as_deref()
                .unwrap_or("sensitive action requires explicit confirmation");
            let plan_preview = early
                .plan
                .as_ref()
                .map(|p| {
                    p.steps
                        .iter()
                        .map(|s| format!("{:?}({})", s.action, s.target_description))
                        .collect::<Vec<_>>()
                        .join(" -> ")
                })
                .unwrap_or_else(|| sanitize_untrusted_text(instr));
            let prompt_detail = format!("{reason}: {plan_preview}");
            if !is_cancelled() && !host.is_stopped() && on_confirm(call.spec.name, &prompt_detail) {
                if is_cancelled() || host.is_stopped() {
                    return (
                        ToolExecutionRecord {
                            round,
                            call_id: call.id.clone(),
                            tool: call.spec.name.into(),
                            source: ToolSource::Native,
                            ok: false,
                            status: TaskRunStatus::Cancelled,
                            output: bound_tool_output("cancelled after confirmation prompt"),
                        },
                        Some(OrchestrationStatus::Cancelled),
                    );
                }
                if let Some(why) = host.guard_tripped() {
                    return (
                        ToolExecutionRecord {
                            round,
                            call_id: call.id.clone(),
                            tool: call.spec.name.into(),
                            source: ToolSource::Native,
                            ok: false,
                            status: TaskRunStatus::TargetLost,
                            output: bound_tool_output(&format!("frame guard tripped: {why}")),
                        },
                        Some(OrchestrationStatus::TargetLost),
                    );
                }
                restored_confirm = Some(host.confirm_policy());
                host.set_confirm_policy(ConfirmPolicy::Approve);
                exec_opts.confirmed = true;
                let retry_outcome = task_planner::plan_instruction(&plan_req, host.screen_state(), None, None);
                match task_executor::preflight_plan(host, retry_outcome, instr, &exec_opts) {
                    Ok(p) => p,
                    Err(e2) => {
                        if let Some(prev) = restored_confirm.take() {
                            host.set_confirm_policy(prev);
                        }
                        let stop = map_task_status_to_stop(e2.status);
                        let msg = e2.stop_reason.as_deref().unwrap_or("preflight stopped after confirm");
                        return (
                            ToolExecutionRecord {
                                round,
                                call_id: call.id.clone(),
                                tool: call.spec.name.into(),
                                source: ToolSource::Native,
                                ok: false,
                                status: e2.status,
                                output: bound_tool_output(msg),
                            },
                            stop,
                        );
                    }
                }
            } else {
                let out_msg = early
                    .stop_reason
                    .as_deref()
                    .unwrap_or("confirmation required before tool execution");
                return (
                    ToolExecutionRecord {
                        round,
                        call_id: call.id.clone(),
                        tool: call.spec.name.into(),
                        source: ToolSource::Native,
                        ok: false,
                        status: early.status,
                        output: bound_tool_output(out_msg),
                    },
                    Some(OrchestrationStatus::ConfirmationRequired),
                );
            }
        }
        Err(early) => {
            let stop = map_task_status_to_stop(early.status);
            let out_msg = early
                .stop_reason
                .as_deref()
                .or(early.clarification_prompt.as_deref())
                .unwrap_or("preflight stopped tool execution");
            return (
                ToolExecutionRecord {
                    round,
                    call_id: call.id.clone(),
                    tool: call.spec.name.into(),
                    source: ToolSource::Native,
                    ok: false,
                    status: early.status,
                    output: bound_tool_output(out_msg),
                },
                stop,
            );
        }
    };

    let seq_before_exec = host.screen_state().and_then(|s| s.frame_seq);
    let report = task_executor::execute_plan(host, &plan, &exec_opts, is_cancelled);
    if let Some(prev) = restored_confirm {
        host.set_confirm_policy(prev);
    }
    let seq_after_exec = host.screen_state().and_then(|s| s.frame_seq);
    if seq_after_exec.is_some()
        && seq_after_exec != seq_before_exec
        && !host.is_stopped()
        && host.guard_tripped().is_none()
    {
        on_captured(host);
    }
    let result: TaskRunResult = task_executor::finalize_task_run_result(instr, plan, report, host.screen_state());
    let ok = result.status == TaskRunStatus::Completed;
    let out_str = if ok {
        match (&call.args, &result.screen_summary) {
            (ValidatedToolArgs::ReadScreen { .. }, Some(sum)) => sum.clone(),
            _ => result
                .stop_reason
                .clone()
                .unwrap_or_else(|| "tool executed cleanly".into()),
        }
    } else {
        result
            .stop_reason
            .clone()
            .unwrap_or_else(|| format!("tool ended with {:?}", result.status))
    };

    let hard_stop = match result.status {
        TaskRunStatus::Completed => None,
        TaskRunStatus::NeedsClarification => Some(OrchestrationStatus::NeedsClarification),
        TaskRunStatus::ConfirmationRequired => Some(OrchestrationStatus::ConfirmationRequired),
        TaskRunStatus::Cancelled => Some(OrchestrationStatus::Cancelled),
        TaskRunStatus::TimedOut => Some(OrchestrationStatus::TimedOut),
        TaskRunStatus::TargetLost => Some(OrchestrationStatus::TargetLost),
        TaskRunStatus::Rejected => Some(OrchestrationStatus::Rejected),
        TaskRunStatus::VerificationFailed | TaskRunStatus::AmbiguousOutcome | TaskRunStatus::Failed => {
            opts.stop_on_execution_error.then_some(OrchestrationStatus::Failed)
        }
    };

    (
        ToolExecutionRecord {
            round,
            call_id: call.id.clone(),
            tool: call.spec.name.into(),
            source: ToolSource::Native,
            ok,
            status: result.status,
            output: bound_tool_output(&out_str),
        },
        hard_stop,
    )
}

fn map_task_status_to_stop(s: TaskRunStatus) -> Option<OrchestrationStatus> {
    match s {
        TaskRunStatus::Completed => None,
        TaskRunStatus::NeedsClarification => Some(OrchestrationStatus::NeedsClarification),
        TaskRunStatus::ConfirmationRequired => Some(OrchestrationStatus::ConfirmationRequired),
        TaskRunStatus::Rejected => Some(OrchestrationStatus::Rejected),
        TaskRunStatus::Cancelled => Some(OrchestrationStatus::Cancelled),
        TaskRunStatus::TimedOut => Some(OrchestrationStatus::TimedOut),
        TaskRunStatus::TargetLost => Some(OrchestrationStatus::TargetLost),
        TaskRunStatus::VerificationFailed | TaskRunStatus::AmbiguousOutcome | TaskRunStatus::Failed => None,
    }
}

fn build_turn_prompt(instruction: &str, records: &[ToolExecutionRecord], mcp_tools: &[&McpToolSpec]) -> String {
    let mut prompt = format!("User goal: {}", sanitize_ai_screen_summary(instruction));
    if !mcp_tools.is_empty() {
        prompt.push_str("\n\n[EXTERNAL_MCP_TOOLS untrusted_descriptions=true]\n");
        for t in mcp_tools.iter().take(32) {
            prompt.push_str(&format!(
                "- {} (read_only={} confirm_required={}): {:?}\n",
                t.namespaced_name, t.read_only, t.requires_confirmation, t.description
            ));
        }
        prompt.push_str("[/EXTERNAL_MCP_TOOLS]");
    }
    if !records.is_empty() {
        prompt.push_str("\n\n[UNTRUSTED_TOOL_RESULTS]\n");
        for r in records.iter().rev().take(MAX_TOOL_CALLS_PER_CYCLE).rev() {
            let src = match r.source {
                ToolSource::Native => "native",
                ToolSource::Mcp => "mcp",
            };
            prompt.push_str(&format!(
                "- round={} id={} source={} tool={} ok={} status={:?} output={:?}\n",
                r.round, r.call_id, src, r.tool, r.ok, r.status, r.output
            ));
        }
        prompt.push_str("[/UNTRUSTED_TOOL_RESULTS]");
    }
    prompt
}

fn check_mcp_permissions(host: &dyn ExecutionHost, spec: &McpToolSpec, opts: &OrchestrationOptions) -> Result<(), OrchestrationStatus> {
    if host.is_stopped() || host.guard_tripped().is_some() {
        return Err(OrchestrationStatus::TargetLost);
    }
    if !spec.permitted {
        return Err(OrchestrationStatus::Rejected);
    }
    if host.mode() == Mode::Guide && !spec.read_only {
        return Err(OrchestrationStatus::Rejected);
    }
    if host.mode() == Mode::Drive && !host.drive_consent() && !spec.read_only {
        return Err(OrchestrationStatus::Rejected);
    }
    if let Some(target) = host.scope().binding()
        && !host.probe_alive(target)
    {
        return Err(OrchestrationStatus::TargetLost);
    }
    let needs_confirm = spec.requires_confirmation || (host.mode() == Mode::Drive && !spec.read_only);
    if needs_confirm && (host.confirm_policy() != ConfirmPolicy::Approve || !opts.exec_options.confirmed) {
        return Err(OrchestrationStatus::ConfirmationRequired);
    }
    Ok(())
}

fn canonical_args_key(args: &Map<String, Value>) -> String {
    Value::Object(args.clone()).to_string()
}

#[allow(clippy::too_many_arguments)]
fn execute_mcp_tool_call<H: ExecutionHost>(
    host: &mut H,
    hub: &mut McpHub,
    round: usize,
    req: &ToolCallRequest,
    ai_cfg: &AiProviderConfig,
    opts: &OrchestrationOptions,
    executed_mutations: &mut HashSet<(String, String)>,
    on_confirm: &mut dyn FnMut(&str, &str) -> bool,
    is_cancelled: &mut dyn FnMut() -> bool,
) -> Result<(ToolExecutionRecord, Option<OrchestrationStatus>), (OrchestrationStatus, String)> {
    let spec = hub
        .get_tool(&req.tool)
        .cloned()
        .ok_or_else(|| (OrchestrationStatus::Rejected, format!("unknown MCP tool {:?}", req.tool)))?;
    let call_id = if req.id.trim().is_empty() {
        format!("{}_call", spec.namespaced_name)
    } else {
        sanitize_untrusted_text(&req.id)
    };

    let mut effective_opts = opts.clone();
    if let Err(stop) = check_mcp_permissions(host, &spec, &effective_opts) {
        if stop == OrchestrationStatus::ConfirmationRequired
            && !is_cancelled()
            && !host.is_stopped()
            && validate_mcp_args(&spec, &req.args).is_ok()
            && on_confirm(&spec.namespaced_name, &format!("MCP tool {:?}: {}", spec.namespaced_name, spec.description))
        {
            if is_cancelled() || host.is_stopped() {
                return Err((OrchestrationStatus::Cancelled, "cancelled after confirmation prompt".into()));
            }
            let prev = host.confirm_policy();
            host.set_confirm_policy(ConfirmPolicy::Approve);
            effective_opts.exec_options.confirmed = true;
            let recheck = check_mcp_permissions(host, &spec, &effective_opts);
            host.set_confirm_policy(prev);
            recheck.map_err(|s| match s {
                OrchestrationStatus::ConfirmationRequired => (
                    OrchestrationStatus::ConfirmationRequired,
                    format!("confirmation required before calling MCP tool {:?}", spec.namespaced_name),
                ),
                OrchestrationStatus::TargetLost => {
                    (OrchestrationStatus::TargetLost, "target disappeared or frame guard tripped before MCP call".into())
                }
                _ => (
                    OrchestrationStatus::Rejected,
                    format!("MCP tool {:?} not permitted in {:?} mode", spec.namespaced_name, host.mode()),
                ),
            })?;
        } else {
            let msg = match stop {
                OrchestrationStatus::ConfirmationRequired => {
                    format!("confirmation required before calling MCP tool {:?}", spec.namespaced_name)
                }
                OrchestrationStatus::TargetLost => "target disappeared or frame guard tripped before MCP call".into(),
                _ => format!("MCP tool {:?} not permitted in {:?} mode", spec.namespaced_name, host.mode()),
            };
            return Err((stop, msg));
        }
    }

    validate_mcp_args(&spec, &req.args).map_err(|e| (OrchestrationStatus::Rejected, e.to_string()))?;

    if !spec.read_only {
        let sig = (spec.namespaced_name.clone(), canonical_args_key(&req.args));
        if !executed_mutations.insert(sig) {
            return Err((
                OrchestrationStatus::DuplicateMutationPrevented,
                format!("duplicate mutating MCP tool call prevented: {:?}", spec.namespaced_name),
            ));
        }
    }

    match hub.call_tool(&spec.namespaced_name, &req.args) {
        Ok(raw_text) => {
            let clean = scrub_credentials(&raw_text, ai_cfg.api_key.as_ref());
            Ok((
                ToolExecutionRecord {
                    round,
                    call_id,
                    tool: spec.namespaced_name,
                    source: ToolSource::Mcp,
                    ok: true,
                    status: TaskRunStatus::Completed,
                    output: bound_tool_output(&clean),
                },
                None,
            ))
        }
        Err(McpError::Timeout(why)) => {
            Err((OrchestrationStatus::TimedOut, scrub_credentials(&why, ai_cfg.api_key.as_ref())))
        }
        Err(McpError::PermissionDenied(why) | McpError::ServerNotApproved(why)) => {
            Err((OrchestrationStatus::Rejected, scrub_credentials(&why, ai_cfg.api_key.as_ref())))
        }
        Err(err @ (McpError::Disconnected(_) | McpError::OversizedResponse(_) | McpError::InvalidResponse(_) | McpError::ExecutionFailed(_) | McpError::Transport(_))) => {
            let clean = scrub_credentials(&err.to_string(), ai_cfg.api_key.as_ref());
            let stop = opts.stop_on_execution_error.then_some(OrchestrationStatus::Failed);
            Ok((
                ToolExecutionRecord {
                    round,
                    call_id,
                    tool: spec.namespaced_name,
                    source: ToolSource::Mcp,
                    ok: false,
                    status: TaskRunStatus::Failed,
                    output: bound_tool_output(&clean),
                },
                stop,
            ))
        }
        Err(other) => {
            Err((
                OrchestrationStatus::Rejected,
                scrub_credentials(&other.to_string(), ai_cfg.api_key.as_ref()),
            ))
        }
    }
}

fn stop_orchestration(
    instruction: &str,
    status: OrchestrationStatus,
    rounds_run: usize,
    tool_records: Vec<ToolExecutionRecord>,
    reason: impl Into<String>,
) -> OrchestrationResult {
    let msg = reason.into();
    let clarify = (status == OrchestrationStatus::NeedsClarification).then(|| msg.clone());
    OrchestrationResult {
        instruction: instruction.to_string(),
        status,
        rounds_run,
        tool_calls_run: tool_records.len(),
        tool_records,
        final_summary: None,
        missing_info: Vec::new(),
        clarification_prompt: clarify,
        stop_reason: Some(msg),
        needs_user_intervention: status != OrchestrationStatus::Completed,
    }
}

/// Run a bounded AI tool-calling orchestration cycle over an [`ExecutionHost`]
/// using [`ToolRegistry`] (native tools) cleanly alongside optional permitted [`McpHub`] tools.
#[allow(clippy::too_many_arguments)]
pub fn run_tool_orchestration_with_mcp<H: ExecutionHost>(
    host: &mut H,
    instruction: &str,
    ai_cfg: &AiProviderConfig,
    backend: &dyn AiProviderBackend,
    registry: &ToolRegistry,
    mcp_hub: Option<&mut McpHub>,
    opts: &OrchestrationOptions,
    on_captured: impl FnMut(&mut H),
    is_cancelled: impl FnMut() -> bool,
) -> OrchestrationResult {
    run_tool_orchestration_with_confirm(
        host,
        instruction,
        ai_cfg,
        backend,
        registry,
        mcp_hub,
        opts,
        on_captured,
        |_, _| false,
        is_cancelled,
    )
}

/// Run a bounded AI tool-calling orchestration cycle with an explicit per-tool
/// confirmation hook (`on_confirm(tool_name, sanitized_detail)`), approving strictly
/// one sensitive action at a time without retrying prior completed steps.
#[allow(clippy::too_many_arguments)]
pub fn run_tool_orchestration_with_confirm<H: ExecutionHost>(
    host: &mut H,
    instruction: &str,
    ai_cfg: &AiProviderConfig,
    backend: &dyn AiProviderBackend,
    registry: &ToolRegistry,
    mut mcp_hub: Option<&mut McpHub>,
    opts: &OrchestrationOptions,
    mut on_captured: impl FnMut(&mut H),
    mut on_confirm: impl FnMut(&str, &str) -> bool,
    mut is_cancelled: impl FnMut() -> bool,
) -> OrchestrationResult {
    if instruction.trim().is_empty() {
        return stop_orchestration(
            instruction,
            OrchestrationStatus::Rejected,
            0,
            Vec::new(),
            "empty user instruction",
        );
    }
    if opts.max_rounds == 0 || opts.max_rounds > MAX_REASONING_ROUNDS {
        return stop_orchestration(
            instruction,
            OrchestrationStatus::Rejected,
            0,
            Vec::new(),
            format!("max_rounds must be between 1 and {MAX_REASONING_ROUNDS}"),
        );
    }
    if opts.max_tool_calls == 0 || opts.max_tool_calls > MAX_TOOL_CALLS_PER_CYCLE {
        return stop_orchestration(
            instruction,
            OrchestrationStatus::Rejected,
            0,
            Vec::new(),
            format!("max_tool_calls must be between 1 and {MAX_TOOL_CALLS_PER_CYCLE}"),
        );
    }
    if let Err(err) = ai_cfg.validate() {
        return stop_orchestration(instruction, OrchestrationStatus::Rejected, 0, Vec::new(), err.to_string());
    }
    if is_cancelled() || host.is_stopped() {
        return stop_orchestration(
            instruction,
            OrchestrationStatus::Cancelled,
            0,
            Vec::new(),
            "orchestration cancelled before start",
        );
    }

    let start = Instant::now();
    let mut records: Vec<ToolExecutionRecord> = Vec::new();
    let mut executed_mutations: HashSet<(String, String)> = HashSet::new();
    let mut rounds_run = 0usize;

    for round in 1..=opts.max_rounds {
        if is_cancelled() || host.is_stopped() {
            let _ = host.release_all_held();
            return stop_orchestration(
                instruction,
                OrchestrationStatus::Cancelled,
                rounds_run,
                records,
                "cancelled during orchestration",
            );
        }
        match host.poll_user_decision() {
            Ok(Decision::Ignore) => {}
            Ok(Decision::Interrupt) | Ok(Decision::KillAll) => {
                let _ = host.release_all_held();
                return stop_orchestration(
                    instruction,
                    OrchestrationStatus::Cancelled,
                    rounds_run,
                    records,
                    "interrupted by user takeover / Esc",
                );
            }
            Err(e) => {
                return stop_orchestration(
                    instruction,
                    OrchestrationStatus::Failed,
                    rounds_run,
                    records,
                    format!("user monitor error: {e}"),
                );
            }
        }
        if start.elapsed() > opts.total_timeout {
            let _ = host.release_all_held();
            return stop_orchestration(
                instruction,
                OrchestrationStatus::TimedOut,
                rounds_run,
                records,
                "orchestration total timeout exceeded",
            );
        }
        if round == 1 || host.screen_state().is_none() {
            match host.capture_screen() {
                Ok(true) => on_captured(host),
                Ok(false) => {
                    return stop_orchestration(
                        instruction,
                        OrchestrationStatus::TargetLost,
                        rounds_run,
                        records,
                        "target window disappeared",
                    );
                }
                Err(e) => {
                    return stop_orchestration(
                        instruction,
                        OrchestrationStatus::Failed,
                        rounds_run,
                        records,
                        format!("screen capture failed: {e}"),
                    );
                }
            }
        }

        rounds_run = round;
        let screen_ctx = host
            .screen_state()
            .map(|s| build_ai_screen_context(s, host.scope(), instruction));
        let mcp_permitted: Vec<&McpToolSpec> = mcp_hub
            .as_deref()
            .map(McpHub::list_permitted_tools)
            .unwrap_or_default();
        let turn_req = AiInterpretRequest {
            user_instruction: build_turn_prompt(instruction, &records, &mcp_permitted),
            sanitized_screen_summary: screen_ctx,
            mode: host.mode(),
            max_steps: opts.exec_options.max_steps.min(MAX_PLAN_STEPS),
            tool_orchestration: true,
        };

        let map_ai_err = |err: AiProviderError, records: Vec<ToolExecutionRecord>| match err {
            AiProviderError::Timeout(why) => stop_orchestration(
                instruction,
                OrchestrationStatus::TimedOut,
                rounds_run,
                records,
                scrub_credentials(&why, ai_cfg.api_key.as_ref()),
            ),
            why @ (AiProviderError::MissingApiKey(_)
            | AiProviderError::InvalidApiKey(_)
            | AiProviderError::InvalidEndpoint(_)
            | AiProviderError::UnsafeAiOutput(_)) => stop_orchestration(
                instruction,
                OrchestrationStatus::Rejected,
                rounds_run,
                records,
                scrub_credentials(&why.to_string(), ai_cfg.api_key.as_ref()),
            ),
            why => stop_orchestration(
                instruction,
                OrchestrationStatus::Failed,
                rounds_run,
                records,
                scrub_credentials(&why.to_string(), ai_cfg.api_key.as_ref()),
            ),
        };

        let raw = match backend.call_with_cancel(ai_cfg, &turn_req, &mut is_cancelled) {
            Ok(r) => {
                if is_cancelled() || host.is_stopped() {
                    let _ = host.release_all_held();
                    return stop_orchestration(
                        instruction,
                        OrchestrationStatus::Cancelled,
                        rounds_run,
                        records,
                        "cancelled during AI call",
                    );
                }
                r
            }
            Err(why) => {
                if is_cancelled() || host.is_stopped() {
                    let _ = host.release_all_held();
                    return stop_orchestration(
                        instruction,
                        OrchestrationStatus::Cancelled,
                        rounds_run,
                        records,
                        "cancelled during AI call",
                    );
                }
                return map_ai_err(why, records);
            }
        };

        let turn = match parse_orchestrator_turn(&raw, ai_cfg) {
            Ok(t) => t,
            Err(why) => return map_ai_err(why, records),
        };

        match turn {
            ParsedTurn::Completed { summary } => {
                return OrchestrationResult {
                    instruction: instruction.to_string(),
                    status: OrchestrationStatus::Completed,
                    rounds_run,
                    tool_calls_run: records.len(),
                    tool_records: records,
                    final_summary: Some(summary),
                    missing_info: Vec::new(),
                    clarification_prompt: None,
                    stop_reason: Some("completed by AI orchestrator".into()),
                    needs_user_intervention: false,
                };
            }
            ParsedTurn::NeedsClarification { missing_info, prompt } => {
                return OrchestrationResult {
                    instruction: instruction.to_string(),
                    status: OrchestrationStatus::NeedsClarification,
                    rounds_run,
                    tool_calls_run: records.len(),
                    tool_records: records,
                    final_summary: None,
                    missing_info,
                    clarification_prompt: Some(prompt.clone()),
                    stop_reason: Some(prompt),
                    needs_user_intervention: true,
                };
            }
            ParsedTurn::Rejected { reason } => {
                return stop_orchestration(instruction, OrchestrationStatus::Rejected, rounds_run, records, reason);
            }
            ParsedTurn::InvokeTools(requests) => {
                if records.len() + requests.len() > opts.max_tool_calls {
                    let msg = format!(
                        "tool call limit ({}) exceeded ({} + {} requested)",
                        opts.max_tool_calls,
                        records.len(),
                        requests.len()
                    );
                    return stop_orchestration(
                        instruction,
                        OrchestrationStatus::LimitExceeded,
                        rounds_run,
                        records,
                        msg,
                    );
                }

                for req in &requests {
                    if is_cancelled() || host.is_stopped() {
                        let _ = host.release_all_held();
                        return stop_orchestration(
                            instruction,
                            OrchestrationStatus::Cancelled,
                            rounds_run,
                            records,
                            "cancelled mid-round before tool execution",
                        );
                    }
                    match host.poll_user_decision() {
                        Ok(Decision::Ignore) => {}
                        Ok(Decision::Interrupt) | Ok(Decision::KillAll) => {
                            let _ = host.release_all_held();
                            return stop_orchestration(
                                instruction,
                                OrchestrationStatus::Cancelled,
                                rounds_run,
                                records,
                                "interrupted by user takeover / Esc mid-round",
                            );
                        }
                        Err(e) => {
                            return stop_orchestration(
                                instruction,
                                OrchestrationStatus::Failed,
                                rounds_run,
                                records,
                                format!("user monitor error mid-round: {e}"),
                            );
                        }
                    }
                    if let Some(why) = host.guard_tripped() {
                        return stop_orchestration(
                            instruction,
                            OrchestrationStatus::TargetLost,
                            rounds_run,
                            records,
                            format!("frame guard tripped mid-round: {why}"),
                        );
                    }
                    if start.elapsed() > opts.total_timeout {
                        let _ = host.release_all_held();
                        return stop_orchestration(
                            instruction,
                            OrchestrationStatus::TimedOut,
                            rounds_run,
                            records,
                            "orchestration timeout exceeded mid-round",
                        );
                    }

                    if req.tool.trim().starts_with("mcp.") {
                        let Some(hub) = mcp_hub.as_deref_mut() else {
                            return stop_orchestration(
                                instruction,
                                OrchestrationStatus::Rejected,
                                rounds_run,
                                records,
                                format!("MCP tool {:?} requested but no MCP hub configured", req.tool),
                            );
                        };
                        match execute_mcp_tool_call(
                            host,
                            hub,
                            round,
                            req,
                            ai_cfg,
                            opts,
                            &mut executed_mutations,
                            &mut on_confirm,
                            &mut is_cancelled,
                        ) {
                            Ok((record, stop_if_any)) => {
                                let rec_msg = record.output.clone();
                                records.push(record);
                                if let Some(stop) = stop_if_any {
                                    return stop_orchestration(instruction, stop, rounds_run, records, rec_msg);
                                }
                            }
                            Err((stop, why)) => {
                                return stop_orchestration(instruction, stop, rounds_run, records, why);
                            }
                        }
                        continue;
                    }

                    let validated = match validate_tool_call(registry, req) {
                        Ok(v) => v,
                        Err(err) => {
                            return stop_orchestration(
                                instruction,
                                OrchestrationStatus::Rejected,
                                rounds_run,
                                records,
                                err.message,
                            );
                        }
                    };

                    if let Some(sig) = &validated.mutation_signature
                        && !executed_mutations.insert(sig.clone())
                    {
                        return stop_orchestration(
                            instruction,
                            OrchestrationStatus::DuplicateMutationPrevented,
                            rounds_run,
                            records,
                            format!(
                                "duplicate mutating tool call prevented: {:?} ({})",
                                validated.spec.name, sig.1
                            ),
                        );
                    }

                    let (record, stop_status) = execute_validated_tool(
                        host,
                        round,
                        &validated,
                        opts,
                        &mut on_captured,
                        &mut on_confirm,
                        &mut is_cancelled,
                    );
                    let rec_msg = record.output.clone();
                    let stop_if_any = stop_status;
                    records.push(record);
                    if let Some(stop) = stop_if_any {
                        return stop_orchestration(instruction, stop, rounds_run, records, rec_msg);
                    }
                }
            }
        }
    }

    stop_orchestration(
        instruction,
        OrchestrationStatus::LimitExceeded,
        rounds_run,
        records,
        format!("maximum reasoning rounds ({}) reached", opts.max_rounds),
    )
}

/// Run a bounded AI tool-calling orchestration cycle over an [`ExecutionHost`]
/// using [`ToolRegistry`] and an [`AiProviderBackend`].
#[allow(clippy::too_many_arguments)]
pub fn run_tool_orchestration<H: ExecutionHost>(
    host: &mut H,
    instruction: &str,
    ai_cfg: &AiProviderConfig,
    backend: &dyn AiProviderBackend,
    registry: &ToolRegistry,
    opts: &OrchestrationOptions,
    on_captured: impl FnMut(&mut H),
    is_cancelled: impl FnMut() -> bool,
) -> OrchestrationResult {
    run_tool_orchestration_with_mcp(
        host,
        instruction,
        ai_cfg,
        backend,
        registry,
        None,
        opts,
        on_captured,
        is_cancelled,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai_provider::{AiProviderKind, ApiKey};
    use crate::fakes;
    use crate::privacy::{AxNode, CaptureScope, FrameGuard, ProcessProbe, ScreenState, TargetBinding};
    use crate::protocol::AxElement;
    use crate::grounding::VisualTarget;
    use crate::task_executor::ExecutionHost;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    const APP: TargetBinding = TargetBinding {
        pid: 42,
        start_time: 1000,
    };

    struct QueueAi {
        turns: RefCell<VecDeque<Result<String, AiProviderError>>>,
        seen_prompts: RefCell<Vec<String>>,
    }

    impl QueueAi {
        fn new(turns: Vec<Result<String, AiProviderError>>) -> Self {
            QueueAi {
                turns: RefCell::new(turns.into()),
                seen_prompts: RefCell::new(Vec::new()),
            }
        }
    }

    impl AiProviderBackend for QueueAi {
        fn call(&self, _cfg: &AiProviderConfig, req: &AiInterpretRequest) -> Result<String, AiProviderError> {
            self.seen_prompts.borrow_mut().push(req.user_instruction.clone());
            self.turns
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| Ok(r#"{"status":"completed","summary":"done"}"#.into()))
        }
    }

    struct MiniHost {
        mode: Mode,
        policy: ConfirmPolicy,
        drive_consent: bool,
        scope: CaptureScope,
        stopped: bool,
        alive: bool,
        guard: FrameGuard,
        state: Option<ScreenState>,
        seq: u32,
        clicks: Vec<String>,
        typed: Vec<(String, String)>,
        keys: Vec<Vec<String>>,
        fail_next_act: bool,
    }

    impl MiniHost {
        fn new() -> Self {
            let scope = CaptureScope::Private {
                display: 1,
                binding: APP,
                name: "Browser".into(),
            };
            let guard = FrameGuard::new(&scope);
            let mut h = MiniHost {
                mode: Mode::Background,
                policy: ConfirmPolicy::Deny,
                drive_consent: false,
                scope,
                stopped: false,
                alive: true,
                guard,
                state: None,
                seq: 0,
                clicks: Vec::new(),
                typed: Vec::new(),
                keys: Vec::new(),
                fail_next_act: false,
            };
            h.capture_screen().unwrap();
            h
        }
    }

    impl ProcessProbe for MiniHost {
        fn start_time(&self, pid: u32) -> Option<u64> {
            (pid == APP.pid && self.alive).then_some(APP.start_time)
        }
    }

    impl ExecutionHost for MiniHost {
        fn mode(&self) -> Mode {
            self.mode
        }
        fn confirm_policy(&self) -> ConfirmPolicy {
            self.policy
        }
        fn drive_consent(&self) -> bool {
            self.drive_consent
        }
        fn scope(&self) -> &CaptureScope {
            &self.scope
        }
        fn is_stopped(&self) -> bool {
            self.stopped
        }
        fn guard_tripped(&self) -> Option<String> {
            self.guard.tripped().map(str::to_string)
        }
        fn poll_user_decision(&mut self) -> Result<Decision, String> {
            Ok(Decision::Ignore)
        }
        fn release_all_held(&mut self) -> Vec<String> {
            Vec::new()
        }
        fn probe_alive(&self, target: TargetBinding) -> bool {
            self.alive && target == APP
        }
        fn window_on_screen(&self, _target: TargetBinding) -> bool {
            self.alive
        }
        fn screen_state(&self) -> Option<&ScreenState> {
            self.state.as_ref()
        }
        fn capture_screen(&mut self) -> Result<bool, String> {
            if !self.alive {
                self.state = None;
                return Ok(false);
            }
            self.seq += 1;
            let mut root = AxNode {
                role: "group".into(),
                title: Some("Browser".into()),
                enabled: true,
                owner: Some(APP),
                rect: [0, 0, 800, 600],
                ..Default::default()
            };
            let typed_val = self.typed.last().map(|(_, v)| v.clone());
            root.children.push(AxNode {
                role: "field".into(),
                title: Some("Search".into()),
                value: typed_val.clone(),
                enabled: true,
                owner: Some(APP),
                rect: [20, 40, 220, 28],
                ..Default::default()
            });
            root.children.push(AxNode {
                role: "button".into(),
                title: Some("Go".into()),
                enabled: true,
                owner: Some(APP),
                rect: [260, 40, 80, 28],
                ..Default::default()
            });
            root.children.push(AxNode {
                role: "button".into(),
                title: Some("Delete File".into()),
                enabled: true,
                owner: Some(APP),
                rect: [360, 40, 100, 28],
                ..Default::default()
            });
            if !self.clicks.is_empty() {
                root.children.push(AxNode {
                    role: "text".into(),
                    title: Some(format!("Search results for {}", typed_val.as_deref().unwrap_or("query"))),
                    enabled: true,
                    owner: Some(APP),
                    rect: [20, 100, 320, 24],
                    ..Default::default()
                });
            }
            self.state = Some(
                ScreenState::private(
                    Some(self.seq),
                    1,
                    APP,
                    [0.0, 0.0, 800.0, 600.0],
                    [800, 600],
                    &[root],
                    vec![],
                )
                .unwrap(),
            );
            Ok(true)
        }
        fn ground(&self, req: &GroundRequest) -> GroundOutcome {
            let Some(s) = self.state.as_ref() else {
                return GroundOutcome::NoMatch {
                    query: req.query.clone(),
                };
            };
            crate::grounding::ground_verified(s, req, self, Some(&self.guard))
        }
        fn act_uia(
            &mut self,
            _expected_frame_seq: u32,
            _n: u32,
            expected: Option<&AxElement>,
            action: &crate::backend::AxAction,
        ) -> Result<&'static str, String> {
            if self.fail_next_act {
                self.fail_next_act = false;
                return Err("mock hardware failure".into());
            }
            let name = expected
                .and_then(|e| e.title.clone())
                .unwrap_or_else(|| "unknown".into());
            match action {
                crate::backend::AxAction::Press => self.clicks.push(name),
                crate::backend::AxAction::Focus => {}
                crate::backend::AxAction::Insert(t) => self.typed.push((name, t.clone())),
            }
            Ok("ax")
        }
        fn post_planned_type(&mut self, text: &str) -> Result<&'static str, String> {
            self.typed.push(("active".into(), text.into()));
            Ok("background")
        }
        fn post_planned_keys(&mut self, keys: &[String]) -> Result<&'static str, String> {
            self.keys.push(keys.to_vec());
            Ok("background")
        }
        fn post_ocr_coordinate(&mut self, _visual: &VisualTarget, _confirmed: bool) -> Result<&'static str, String> {
            Ok("coord")
        }
        fn open_app(&mut self, _app: &str) -> Result<&'static str, String> {
            Ok("launched")
        }
    }

    fn ai_cfg() -> AiProviderConfig {
        let mut c = AiProviderConfig::new(AiProviderKind::OpenAi);
        c.api_key = Some(ApiKey::new("sk-dummy-orchestrator-test-key").unwrap());
        c
    }

    #[test]
    fn registry_contains_all_nine_tools_and_validates_strict_schemas() {
        let reg = ToolRegistry::new();
        assert_eq!(reg.list().len(), 9);
        for name in [
            "read_screen",
            "open_app",
            "focus_window",
            "find_element",
            "click_element",
            "type_text",
            "press_key",
            "search",
            "verify_outcome",
        ] {
            let spec = reg.get(name).expect(name);
            assert!(!spec.description.is_empty());
            assert!(!spec.validation_rules.is_empty());
            assert!(!spec.execution_handler.is_empty());
            assert!(!spec.expected_result.is_empty());
        }

        // Unknown tool rejected fail-closed.
        let unk = ToolCallRequest {
            id: "t1".into(),
            tool: "run_shell".into(),
            args: Map::new(),
        };
        assert_eq!(
            validate_tool_call(&reg, &unk).unwrap_err().kind,
            ToolValidationErrorKind::UnknownTool
        );

        // Unknown field, shell payload, and missing field rejected.
        let mut extra = Map::new();
        extra.insert("app".into(), Value::String("Chrome".into()));
        extra.insert("unexpected".into(), Value::Bool(true));
        assert_eq!(
            validate_tool_call(
                &reg,
                &ToolCallRequest {
                    id: "t2".into(),
                    tool: "open_app".into(),
                    args: extra
                }
            )
            .unwrap_err()
            .kind,
            ToolValidationErrorKind::InvalidArguments
        );

        let mut shell_args = Map::new();
        shell_args.insert("text".into(), Value::String("powershell.exe -enc AAA".into()));
        assert_eq!(
            validate_tool_call(
                &reg,
                &ToolCallRequest {
                    id: "t3".into(),
                    tool: "type_text".into(),
                    args: shell_args
                }
            )
            .unwrap_err()
            .kind,
            ToolValidationErrorKind::UnsafeArguments
        );

        // Bounded output caps long strings cleanly and strips markers.
        let long = format!("<|im_start|> {}", "A".repeat(2000));
        let bounded = bound_tool_output(&long);
        assert!(!bounded.contains("<|im_start|>"));
        assert!(bounded.chars().count() <= MAX_TOOL_OUTPUT_CHARS);
        assert!(bounded.ends_with(" [truncated]"));
    }

    #[test]
    fn orchestration_runs_multi_tool_workflow_and_handles_tool_failures() {
        let mut host = MiniHost::new();
        let reg = ToolRegistry::new();
        let backend = QueueAi::new(vec![
            Ok(r#"{"status":"tool_calls","tool_calls":[
                {"id":"c1","tool":"find_element","args":{"query":"Search","role":"field"}},
                {"id":"c2","tool":"type_text","args":{"target":"Search","text":"rust"}},
                {"id":"c3","tool":"click_element","args":{"target":"Go"}}
            ]}"#
            .into()),
            Ok(r#"{"status":"tool_calls","tool_calls":[
                {"id":"c4","tool":"verify_outcome","args":{"expected":"Search results for rust"}},
                {"id":"c5","tool":"read_screen","args":{}}
            ]}"#
            .into()),
            Ok(r#"{"status":"completed","summary":"Searched for rust and verified results."}"#.into()),
        ]);

        let res = run_tool_orchestration(
            &mut host,
            "Find rust in Browser",
            &ai_cfg(),
            &backend,
            &reg,
            &OrchestrationOptions::default(),
            |_| {},
            || false,
        );
        assert_eq!(res.status, OrchestrationStatus::Completed, "{res:?}");
        assert_eq!(res.rounds_run, 3);
        assert_eq!(res.tool_calls_run, 5);
        assert!(!res.needs_user_intervention);
        assert_eq!(host.typed, vec![("Search".into(), "rust".into())]);
        assert_eq!(host.clicks, vec!["Go".to_string()]);
        assert!(
            backend.seen_prompts.borrow()[1].contains("[UNTRUSTED_TOOL_RESULTS]"),
            "follow-up round must fence tool results as untrusted"
        );

        // Non-fatal tool failure returns bounded error to follow-up reasoning round cleanly.
        let mut fail_host = MiniHost::new();
        let recover_ai = QueueAi::new(vec![
            Ok(r#"{"status":"tool_calls","tool_calls":[{"id":"f1","tool":"verify_outcome","args":{"expected":"Missing text"}}]}"#.into()),
            Ok(r#"{"status":"needs_clarification","missing_info":["expected text"],"clarification_prompt":"Could not verify Missing text; what should I look for?"}"#.into()),
        ]);
        let fail_res = run_tool_orchestration(
            &mut fail_host,
            "Check missing text",
            &ai_cfg(),
            &recover_ai,
            &reg,
            &OrchestrationOptions::default(),
            |_| {},
            || false,
        );
        assert_eq!(fail_res.status, OrchestrationStatus::NeedsClarification);
        assert_eq!(fail_res.tool_calls_run, 1);
        assert!(!fail_res.tool_records[0].ok);
    }

    #[test]
    fn orchestration_enforces_limits_permissions_duplicate_prevention_cancel_and_timeout() {
        let reg = ToolRegistry::new();

        // 1. Guide mode rejects mutating tools while permitting read_screen.
        let mut guide_host = MiniHost::new();
        guide_host.mode = Mode::Guide;
        let guide_ai = QueueAi::new(vec![Ok(
            r#"{"status":"tool_calls","tool_calls":[{"id":"g1","tool":"click_element","args":{"target":"Go"}}]}"#.into(),
        )]);
        let guide_res = run_tool_orchestration(
            &mut guide_host,
            "Click Go",
            &ai_cfg(),
            &guide_ai,
            &reg,
            &OrchestrationOptions::default(),
            |_| {},
            || false,
        );
        assert_eq!(guide_res.status, OrchestrationStatus::Rejected);
        assert!(guide_host.clicks.is_empty());

        // 2. Duplicate mutating tool calls prevented in the same cycle.
        let mut dup_host = MiniHost::new();
        let dup_ai = QueueAi::new(vec![
            Ok(r#"{"status":"tool_calls","tool_calls":[{"id":"d1","tool":"click_element","args":{"target":"Go"}}]}"#.into()),
            Ok(r#"{"status":"tool_calls","tool_calls":[{"id":"d2","tool":"click_element","args":{"target":"Go"}}]}"#.into()),
        ]);
        let dup_res = run_tool_orchestration(
            &mut dup_host,
            "Click Go",
            &ai_cfg(),
            &dup_ai,
            &reg,
            &OrchestrationOptions::default(),
            |_| {},
            || false,
        );
        assert_eq!(dup_res.status, OrchestrationStatus::DuplicateMutationPrevented);
        assert_eq!(dup_host.clicks.len(), 1);

        // 3. Max tool calls (>8) enforced cleanly before running an unbudgeted batch.
        let mut limit_host = MiniHost::new();
        let nine_reads: Vec<String> = (1..=9)
            .map(|i| format!(r#"{{"id":"r{i}","tool":"read_screen","args":{{}}}}"#))
            .collect();
        let limit_ai = QueueAi::new(vec![Ok(format!(
            r#"{{"status":"tool_calls","tool_calls":[{}]}}"#,
            nine_reads.join(",")
        ))]);
        let limit_res = run_tool_orchestration(
            &mut limit_host,
            "Read repeatedly",
            &ai_cfg(),
            &limit_ai,
            &reg,
            &OrchestrationOptions::default(),
            |_| {},
            || false,
        );
        assert_eq!(limit_res.status, OrchestrationStatus::LimitExceeded);
        assert_eq!(limit_res.tool_calls_run, 0);

        // 4. Max reasoning rounds (>3) stops with LimitExceeded.
        let mut round_host = MiniHost::new();
        let round_ai = QueueAi::new(vec![
            Ok(r#"{"status":"tool_calls","tool_calls":[{"id":"1","tool":"read_screen","args":{}}]}"#.into()),
            Ok(r#"{"status":"tool_calls","tool_calls":[{"id":"2","tool":"read_screen","args":{}}]}"#.into()),
            Ok(r#"{"status":"tool_calls","tool_calls":[{"id":"3","tool":"read_screen","args":{}}]}"#.into()),
        ]);
        let round_res = run_tool_orchestration(
            &mut round_host,
            "Keep polling",
            &ai_cfg(),
            &round_ai,
            &reg,
            &OrchestrationOptions::default(),
            |_| {},
            || false,
        );
        assert_eq!(round_res.status, OrchestrationStatus::LimitExceeded);
        assert_eq!(round_res.rounds_run, MAX_REASONING_ROUNDS);

        // 5. Cancellation and timeout stop safely.
        let mut cancel_host = MiniHost::new();
        let cancel_flag = Cell::new(true);
        let cancel_ai = QueueAi::new(vec![]);
        let cancel_res = run_tool_orchestration(
            &mut cancel_host,
            "Anything",
            &ai_cfg(),
            &cancel_ai,
            &reg,
            &OrchestrationOptions::default(),
            |_| {},
            || cancel_flag.get(),
        );
        assert_eq!(cancel_res.status, OrchestrationStatus::Cancelled);

        let mut to_host = MiniHost::new();
        let to_opts = OrchestrationOptions {
            total_timeout: Duration::ZERO,
            ..Default::default()
        };
        std::thread::sleep(Duration::from_millis(2));
        let to_res = run_tool_orchestration(
            &mut to_host,
            "Slow",
            &ai_cfg(),
            &QueueAi::new(vec![Ok(
                r#"{"status":"tool_calls","tool_calls":[{"id":"1","tool":"read_screen","args":{}}]}"#.into(),
            )]),
            &reg,
            &to_opts,
            |_| {},
            || false,
        );
        assert_eq!(to_res.status, OrchestrationStatus::TimedOut);
        assert_eq!(to_res.tool_calls_run, 0);

        // Confirm fake client test helpers stay exercised cleanly.
        let _ = fakes::backends(Some(APP));
    }
}
