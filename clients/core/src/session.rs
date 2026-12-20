//! One client session with the brain: send frames and element tables, run the
//! brain's commands through the mode gate, answer confirmations and queries.
//!
//! Defaults are the safe ones: dry-run mode (plan, post nothing), full-screen
//! capture unless the user picks Private mode, confirmations denied by a
//! client without UI, Esc twice stops everything.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Value, json};

use crate::ai_provider::{self, AiInterpretRequest, AiProviderBackend, AiProviderConfig, AiProviderError, ApiKey};
use crate::backend::{AxAction, Backends};
use crate::grounding::{self, CoordinateAuth, GroundOutcome, GroundRejection, GroundRequest, VerifiedCoordinateClick, VisualTarget};
use crate::lines::{self, Line};
use crate::mcp_client::McpHub;
use crate::media::{self, MediaKind};
use crate::plan::{self, Mapping};
use crate::privacy::{self, CaptureScope, FrameGuard, TargetBinding};
use crate::protocol::*;
use crate::safety::{self, ConfirmPolicy, Decision, InputArbiter, UserEvent};
use crate::task_executor::{self, ExecutionHost, ExecutionOptions, ExecutionReport, TaskRunResult, TaskRunStatus};
use crate::task_planner::{self, PlanOutcome, PlanRejection, PlanRequest, TaskPlan};
use crate::tool_orchestrator::{self, OrchestrationOptions, OrchestrationResult, ToolRegistry};
use crate::transport::{Incoming, Transport};
use crate::tts::{self, TtsBackend, TtsConfig, TtsError, TtsRequest, TtsResult};
use crate::voice::{self, MicCaptureBackend, RecordedAudio, SttBackend, SttResult, VoiceCommandResult, VoicePipelineStatus, VoiceTaskOptions};

#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// `client` in session.create, e.g. "freefall-windows/0.1".
    pub client_name: String,
    pub mode: Mode,
    pub scope: CaptureScope,
    pub drive_consent: bool,
    pub confirm: ConfirmPolicy,
    /// `platform` in session.create (macos, windows, linux): the brain plans
    /// ctrl shortcuts on Windows and Linux. From the client name by default.
    pub platform: Option<String>,
}

impl ClientConfig {
    pub fn new(client_name: &str) -> Self {
        ClientConfig {
            client_name: client_name.to_string(),
            mode: Mode::DryRun,
            scope: CaptureScope::FullScreen { display: 1 },
            drive_consent: false,
            confirm: ConfirmPolicy::Deny,
            platform: platform_of(client_name).map(str::to_string),
        }
    }
}

/// Drains the user's input since the last call (the OS monitor).
pub type UserMonitor = Box<dyn FnMut() -> Vec<UserEvent>>;

const KEEP_FRAMES: usize = 16;
const KEEP_TABLES: usize = 8;
const MAX_CLIENT_HISTORY: usize = 200;

fn push_bounded<V>(buf: &mut Vec<V>, value: V) {
    if buf.len() >= MAX_CLIENT_HISTORY {
        let excess = buf.len() + 1 - MAX_CLIENT_HISTORY;
        buf.drain(..excess);
    }
    buf.push(value);
}

pub struct Client<T: Transport> {
    pub cfg: ClientConfig,
    t: T,
    b: Backends,
    started: Instant,
    ids: u64,
    pub session: Option<String>,
    seq: u32,
    frames: VecDeque<(u32, Mapping)>,
    guard: FrameGuard,
    tables: VecDeque<(String, Vec<AxElement>)>,
    last_table_size: Option<[u32; 2]>,
    table_serial: u32,
    screen: Option<privacy::ScreenState>,
    arbiter: InputArbiter,
    in_flight: Vec<String>,
    stopped: bool,
    /// The OS user-input monitor (low-level hooks on Windows), polled between
    /// brain messages and before every command, so takeover and Esc twice
    /// fire while a batch runs.
    monitor: Option<UserMonitor>,
    /// Local-only notes (never sent to the brain or a model).
    pub log: Vec<String>,
    pub said: Vec<String>,
    pub labels: Vec<String>,
    pub results: Vec<CommandResult>,
}

impl<T: Transport> Client<T> {
    pub fn new(cfg: ClientConfig, t: T, b: Backends) -> Self {
        let guard = FrameGuard::new(&cfg.scope);
        Client {
            cfg,
            t,
            b,
            started: Instant::now(),
            ids: 0,
            session: None,
            seq: 0,
            frames: VecDeque::new(),
            guard,
            tables: VecDeque::new(),
            last_table_size: None,
            table_serial: 0,
            screen: None,
            arbiter: InputArbiter::new(),
            in_flight: Vec::new(),
            stopped: false,
            monitor: None,
            log: Vec::new(),
            said: Vec::new(),
            labels: Vec::new(),
            results: Vec::new(),
        }
    }

    pub fn now(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// Latest local unified screen representation (UIA `#N` elements kept
    /// separate from non-actionable OCR observations; never sent over WS).
    pub fn screen_state(&self) -> Option<&privacy::ScreenState> {
        self.screen.as_ref()
    }

    /// Attach sanitized OCR observations for `frame_seq` locally in Private
    /// mode. Never exposes OCR over WebSocket or adds `#N` action references.
    pub fn attach_local_ocr(&mut self, frame_seq: u32, ocr: Vec<privacy::OcrObservation>) -> Result<(), String> {
        if self.guard.tripped().is_some() {
            return Err("cannot attach OCR after frame guard tripped".into());
        }
        if !matches!(self.cfg.scope, CaptureScope::Private { .. }) {
            return Err("OCR observations are allowed in Private mode only".into());
        }
        let state = self
            .screen
            .as_mut()
            .filter(|s| s.frame_seq == Some(frame_seq))
            .ok_or_else(|| "no matching captured frame for OCR attachment".to_string())?;
        state.attach_ocr(ocr)
    }

    /// Ground a natural-language target against the latest verified Private
    /// [`privacy::ScreenState`]. Rejects stopped sessions, tripped frame guards,
    /// missing snapshots, and exited/reused processes fail-closed.
    pub fn ground_element(&self, req: &GroundRequest) -> GroundOutcome {
        if self.stopped {
            return GroundOutcome::Rejected(GroundRejection::FrameGuardTripped("stopped by the user".into()));
        }
        let Some(state) = self.screen.as_ref() else {
            return GroundOutcome::Rejected(GroundRejection::StaleElement(
                "no captured screen state available".into(),
            ));
        };
        grounding::ground_verified(state, req, self.b.probe.as_ref(), Some(&self.guard))
    }

    /// Validate a cached `(table, #n)` UIA reference against the latest verified
    /// [`privacy::ScreenState`]. OCR observations never resolve here.
    pub fn resolve_uia_target(&self, table: &str, expected_frame_seq: u32, n: u32) -> Result<&AxElement, GroundRejection> {
        if self.stopped {
            return Err(GroundRejection::FrameGuardTripped("stopped by the user".into()));
        }
        if let Some(why) = self.guard.tripped() {
            return Err(GroundRejection::FrameGuardTripped(why.to_string()));
        }
        let (_, cached_table) = self
            .tables
            .iter()
            .find(|(t, _)| t == table)
            .ok_or_else(|| GroundRejection::StaleElement(format!("unknown or evicted table {table}")))?;
        let cached = cached_table
            .iter()
            .find(|e| e.n == Some(n))
            .ok_or_else(|| GroundRejection::StaleElement(format!("UIA #{n} missing from table {table}")))?;
        let state = self
            .screen
            .as_ref()
            .ok_or_else(|| GroundRejection::StaleElement("no captured screen state available".into()))?;
        grounding::validate_uia_reference(state, expected_frame_seq, n, Some(cached), self.b.probe.as_ref())
    }

    /// Prepare a coordinate click from a grounded [`VisualTarget`] only after
    /// verifying target-window geometry, process ownership, safety mode, and
    /// explicit confirmation. Never executes input automatically.
    pub fn authorize_ocr_coordinate(
        &self,
        visual: &VisualTarget,
        action_mode: Mode,
        confirmed_by_user: bool,
    ) -> Result<VerifiedCoordinateClick, String> {
        if self.stopped {
            return Err("coordinate_refused: stopped by the user".into());
        }
        let state = self
            .screen
            .as_ref()
            .ok_or_else(|| "coordinate_refused: no captured screen state".to_string())?;
        let windows = self.b.capture.windows();
        let auth = CoordinateAuth {
            session_mode: self.cfg.mode,
            action_mode,
            drive_consent: self.cfg.drive_consent,
            confirm_policy: self.cfg.confirm,
            confirmed_by_user,
            require_confirmation: true,
        };
        grounding::authorize_coordinate_action(
            state,
            visual,
            auth,
            &windows,
            self.b.probe.as_ref(),
            Some(&self.guard),
        )
    }

    /// Build and validate a structured, non-executing [`task_planner::TaskPlan`]
    /// from natural language using the client's current verified [`privacy::ScreenState`].
    pub fn plan_task(&self, instruction: &str, max_steps: usize) -> PlanOutcome {
        if self.stopped {
            return PlanOutcome::Rejected(PlanRejection::UnsafeAction("session stopped by the user".into()));
        }
        let state = self.screen.as_ref();
        let mut req = PlanRequest::new(instruction);
        req.mode = self.cfg.mode;
        req.max_steps = max_steps;
        req.expected_frame_seq = state.and_then(|s| s.frame_seq);
        task_planner::plan_instruction(&req, state, Some(self.b.probe.as_ref()), Some(&self.guard))
    }

    /// Execute a validated [`TaskPlan`] sequentially with safety, target,
    /// confirmation, timeout, and cancellation enforcement.
    pub fn execute_task_plan(&mut self, plan: &TaskPlan, opts: &ExecutionOptions) -> ExecutionReport {
        task_executor::execute_plan(self, plan, opts, || false)
    }

    /// Execute a validated [`TaskPlan`] sequentially with a caller cancellation check.
    pub fn execute_task_plan_with_cancel(
        &mut self,
        plan: &TaskPlan,
        opts: &ExecutionOptions,
        is_cancelled: impl FnMut() -> bool,
    ) -> ExecutionReport {
        task_executor::execute_plan(self, plan, opts, is_cancelled)
    }

    /// Unified Stage 5 computer-use entry point:
    /// capture screen -> attach optional local OCR -> plan & validate ->
    /// check ambiguity & confirmation -> execute sequentially -> verify & recover ->
    /// return structured [`TaskRunResult`].
    pub fn run_user_task(&mut self, instruction: &str, opts: &ExecutionOptions) -> TaskRunResult {
        self.run_user_task_with_ocr(instruction, opts, &mut |_| Ok(()), || false)
    }

    /// Same unified workflow as [`Self::run_user_task`] with an explicit cancellation callback.
    pub fn run_user_task_with_cancel(
        &mut self,
        instruction: &str,
        opts: &ExecutionOptions,
        is_cancelled: impl FnMut() -> bool,
    ) -> TaskRunResult {
        self.run_user_task_with_ocr(instruction, opts, &mut |_| Ok(()), is_cancelled)
    }

    /// Unified workflow allowing local sanitized OCR attachment after screen capture
    /// without ever sending OCR over WebSocket or converting OCR to UIA `#N` IDs.
    pub fn run_user_task_with_ocr(
        &mut self,
        instruction: &str,
        opts: &ExecutionOptions,
        on_capture: &mut dyn FnMut(&mut Self) -> Result<(), String>,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> TaskRunResult {
        if is_cancelled() || self.stopped {
            return task_executor::stop_task_result(
                instruction,
                TaskRunStatus::Cancelled,
                "execution cancelled before start",
            );
        }
        if let Some(why) = self.guard.tripped() {
            return task_executor::stop_task_result(
                instruction,
                TaskRunStatus::TargetLost,
                format!("frame guard tripped: {why}"),
            );
        }
        match self.capture_once() {
            Ok(true) => {
                // Fail-closed privacy: OCR errors keep `ocr_observations` empty while UIA remains intact.
                let _ = on_capture(self);
            }
            Ok(false) => {
                return task_executor::stop_task_result(
                    instruction,
                    TaskRunStatus::TargetLost,
                    "target application window disappeared or refused capture",
                );
            }
            Err(e) => {
                return task_executor::stop_task_result(
                    instruction,
                    TaskRunStatus::Failed,
                    format!("screen capture failed: {e}"),
                );
            }
        }

        let plan = match task_executor::plan_and_preflight(self, instruction, opts) {
            Ok(p) => p,
            Err(early) => return *early,
        };
        let report = task_executor::execute_plan(self, &plan, opts, is_cancelled);
        if self.screen.is_some() && !self.stopped && self.guard.tripped().is_none() {
            let _ = on_capture(self);
        }
        task_executor::finalize_task_run_result(instruction, plan, report, self.screen_state())
    }

    /// Interpret a user instruction with an external AI provider (`OpenAI` or
    /// `Gemini`), returning structured intent/target/step reasoning plus a
    /// validated Stage 5 [`PlanOutcome`].
    pub fn interpret_task_detailed(
        &self,
        instruction: &str,
        ai_cfg: &AiProviderConfig,
        backend: &dyn AiProviderBackend,
        max_steps: usize,
    ) -> Result<ai_provider::AiReasoningSummary, AiProviderError> {
        if self.stopped {
            return Ok(ai_provider::AiReasoningSummary {
                intent: ai_provider::TaskIntent::Unknown,
                target_app: None,
                target_element: None,
                ai_steps: Vec::new(),
                context_chars_sent: 0,
                outcome: PlanOutcome::Rejected(PlanRejection::UnsafeAction(
                    "session stopped by the user".into(),
                )),
            });
        }
        let req = AiInterpretRequest {
            user_instruction: instruction.to_string(),
            sanitized_screen_summary: self
                .screen_state()
                .map(|s| task_executor::build_ai_screen_context(s, &self.cfg.scope, instruction)),
            mode: self.cfg.mode,
            max_steps,
            tool_orchestration: false,
        };
        ai_provider::interpret_to_reasoning(
            ai_cfg,
            backend,
            &req,
            self.screen_state(),
            Some(self.b.probe.as_ref()),
            Some(&self.guard),
        )
    }

    /// Interpret a user instruction with an external AI provider (`OpenAI` or
    /// `Gemini`) and validate it strictly through the Stage 5 planner.
    pub fn interpret_task_with_ai(
        &self,
        instruction: &str,
        ai_cfg: &AiProviderConfig,
        backend: &dyn AiProviderBackend,
        max_steps: usize,
    ) -> Result<PlanOutcome, AiProviderError> {
        self.interpret_task_detailed(instruction, ai_cfg, backend, max_steps)
            .map(|r| r.outcome)
    }

    /// Full AI-backed computer-use pipeline: capture screen -> attach optional
    /// local OCR -> call cloud AI provider -> validate via Stage 5 planner ->
    /// enforce confirmation & SafetyGate -> execute sequentially -> return [`TaskRunResult`].
    pub fn run_ai_task(
        &mut self,
        instruction: &str,
        ai_cfg: &AiProviderConfig,
        backend: &dyn AiProviderBackend,
        opts: &ExecutionOptions,
        on_capture: &mut dyn FnMut(&mut Self) -> Result<(), String>,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> TaskRunResult {
        if is_cancelled() || self.stopped {
            return task_executor::stop_task_result(
                instruction,
                TaskRunStatus::Cancelled,
                "execution cancelled before start",
            );
        }
        if let Some(why) = self.guard.tripped() {
            return task_executor::stop_task_result(
                instruction,
                TaskRunStatus::TargetLost,
                format!("frame guard tripped: {why}"),
            );
        }
        match self.capture_once() {
            Ok(true) => {
                let _ = on_capture(self);
            }
            Ok(false) => {
                return task_executor::stop_task_result(
                    instruction,
                    TaskRunStatus::TargetLost,
                    "target application window disappeared or refused capture",
                );
            }
            Err(e) => {
                return task_executor::stop_task_result(
                    instruction,
                    TaskRunStatus::Failed,
                    format!("screen capture failed: {e}"),
                );
            }
        }
        let outcome = match self.interpret_task_with_ai(instruction, ai_cfg, backend, opts.max_steps) {
            Ok(o) => o,
            Err(err) => return ai_provider::ai_error_to_task_result(instruction, err),
        };
        let plan = match task_executor::preflight_plan(self, outcome, instruction, opts) {
            Ok(p) => p,
            Err(early) => return *early,
        };
        let report = task_executor::execute_plan(self, &plan, opts, is_cancelled);
        if self.screen.is_some() && !self.stopped && self.guard.tripped().is_none() {
            let _ = on_capture(self);
        }
        task_executor::finalize_task_run_result(instruction, plan, report, self.screen_state())
    }

    /// Return the closed registry of Stage 6.3 approved computer-use tools.
    pub fn approved_tools() -> ToolRegistry {
        ToolRegistry::new()
    }

    /// Execute a bounded multi-round AI tool-calling orchestration cycle over
    /// approved tools only (`<= 8` calls, `<= 3` rounds), enforcing `SafetyGate`,
    /// `FrameGuard`, confirmation policies, and duplicate-mutation prevention.
    pub fn run_tool_orchestration(
        &mut self,
        instruction: &str,
        ai_cfg: &AiProviderConfig,
        backend: &dyn AiProviderBackend,
        opts: &OrchestrationOptions,
        is_cancelled: impl FnMut() -> bool,
    ) -> OrchestrationResult {
        self.run_tool_orchestration_with_mcp_and_ocr(
            instruction,
            ai_cfg,
            backend,
            None,
            opts,
            &mut |_| Ok(()),
            is_cancelled,
        )
    }

    /// Execute AI tool orchestration while attaching sanitized local Private-mode
    /// OCR observations on each fresh captured frame.
    pub fn run_tool_orchestration_with_ocr(
        &mut self,
        instruction: &str,
        ai_cfg: &AiProviderConfig,
        backend: &dyn AiProviderBackend,
        opts: &OrchestrationOptions,
        on_capture: &mut dyn FnMut(&mut Self) -> Result<(), String>,
        is_cancelled: impl FnMut() -> bool,
    ) -> OrchestrationResult {
        self.run_tool_orchestration_with_mcp_and_ocr(
            instruction,
            ai_cfg,
            backend,
            None,
            opts,
            on_capture,
            is_cancelled,
        )
    }

    /// Execute bounded multi-round AI tool orchestration with optional approved
    /// external [`McpHub`] servers alongside native Freefall tools.
    pub fn run_tool_orchestration_with_mcp(
        &mut self,
        instruction: &str,
        ai_cfg: &AiProviderConfig,
        backend: &dyn AiProviderBackend,
        mcp_hub: Option<&mut McpHub>,
        opts: &OrchestrationOptions,
        is_cancelled: impl FnMut() -> bool,
    ) -> OrchestrationResult {
        self.run_tool_orchestration_with_mcp_and_ocr(
            instruction,
            ai_cfg,
            backend,
            mcp_hub,
            opts,
            &mut |_| Ok(()),
            is_cancelled,
        )
    }

    /// Execute bounded multi-round AI tool orchestration with optional approved
    /// external [`McpHub`] servers and sanitized Private-mode OCR attachment
    /// after each captured frame (`FrameGuard` & fail-closed privacy preserved).
    #[allow(clippy::too_many_arguments)]
    pub fn run_tool_orchestration_with_mcp_and_ocr(
        &mut self,
        instruction: &str,
        ai_cfg: &AiProviderConfig,
        backend: &dyn AiProviderBackend,
        mcp_hub: Option<&mut McpHub>,
        opts: &OrchestrationOptions,
        on_capture: &mut dyn FnMut(&mut Self) -> Result<(), String>,
        is_cancelled: impl FnMut() -> bool,
    ) -> OrchestrationResult {
        self.run_tool_orchestration_with_mcp_ocr_and_confirm(
            instruction,
            ai_cfg,
            backend,
            mcp_hub,
            opts,
            on_capture,
            &mut |_, _| false,
            is_cancelled,
        )
    }

    /// Execute AI tool orchestration with OCR attachment and an explicit step-level
    /// confirmation callback (`on_confirm(tool_name, detail)`) that approves only a
    /// single pending sensitive tool call without retrying previously completed steps.
    #[allow(clippy::too_many_arguments)]
    pub fn run_tool_orchestration_with_ocr_and_confirm(
        &mut self,
        instruction: &str,
        ai_cfg: &AiProviderConfig,
        backend: &dyn AiProviderBackend,
        opts: &OrchestrationOptions,
        on_capture: &mut dyn FnMut(&mut Self) -> Result<(), String>,
        on_confirm: &mut dyn FnMut(&str, &str) -> bool,
        is_cancelled: impl FnMut() -> bool,
    ) -> OrchestrationResult {
        self.run_tool_orchestration_with_mcp_ocr_and_confirm(
            instruction,
            ai_cfg,
            backend,
            None,
            opts,
            on_capture,
            on_confirm,
            is_cancelled,
        )
    }

    /// Full orchestration entrypoint combining OCR hooks, approved [`McpHub`],
    /// interactive single-step confirmation, and cancellation.
    #[allow(clippy::too_many_arguments)]
    pub fn run_tool_orchestration_with_mcp_ocr_and_confirm(
        &mut self,
        instruction: &str,
        ai_cfg: &AiProviderConfig,
        backend: &dyn AiProviderBackend,
        mcp_hub: Option<&mut McpHub>,
        opts: &OrchestrationOptions,
        on_capture: &mut dyn FnMut(&mut Self) -> Result<(), String>,
        on_confirm: &mut dyn FnMut(&str, &str) -> bool,
        is_cancelled: impl FnMut() -> bool,
    ) -> OrchestrationResult {
        let registry = Self::approved_tools();
        tool_orchestrator::run_tool_orchestration_with_confirm(
            self,
            instruction,
            ai_cfg,
            backend,
            &registry,
            mcp_hub,
            opts,
            |client: &mut Self| {
                if !client.stopped
                    && client.guard.tripped().is_none()
                    && let Err(why) = on_capture(client)
                {
                    push_bounded(&mut client.log, format!("ocr skipped: {why}"));
                }
            },
            on_confirm,
            is_cancelled,
        )
    }

    /// Execute push-to-talk voice command:
    /// Microphone -> STT -> recognized text -> AI orchestration -> Stage 5 safe execution.
    #[allow(clippy::too_many_arguments)]
    pub fn run_voice_task(
        &mut self,
        mic: &mut dyn MicCaptureBackend,
        stt_backend: &dyn SttBackend,
        ai_backend: &dyn AiProviderBackend,
        mcp_hub: Option<&mut McpHub>,
        opts: &VoiceTaskOptions,
        on_stop_record: impl FnOnce() -> bool,
        is_cancelled: impl FnMut() -> bool,
    ) -> VoiceCommandResult {
        self.run_voice_task_with_ocr(
            mic,
            stt_backend,
            ai_backend,
            mcp_hub,
            opts,
            on_stop_record,
            &mut |_| Ok(()),
            is_cancelled,
        )
    }

    /// Execute push-to-talk voice command with sanitized local Private-mode OCR
    /// attachment after each fresh frame capture.
    #[allow(clippy::too_many_arguments)]
    pub fn run_voice_task_with_ocr(
        &mut self,
        mic: &mut dyn MicCaptureBackend,
        stt_backend: &dyn SttBackend,
        ai_backend: &dyn AiProviderBackend,
        mcp_hub: Option<&mut McpHub>,
        opts: &VoiceTaskOptions,
        on_stop_record: impl FnOnce() -> bool,
        on_capture: &mut dyn FnMut(&mut Self) -> Result<(), String>,
        is_cancelled: impl FnMut() -> bool,
    ) -> VoiceCommandResult {
        let registry = Self::approved_tools();
        voice::run_voice_to_orchestration(
            self,
            mic,
            stt_backend,
            ai_backend,
            &registry,
            mcp_hub,
            opts,
            on_stop_record,
            |client: &mut Self| {
                if !client.stopped
                    && client.guard.tripped().is_none()
                    && let Err(why) = on_capture(client)
                {
                    push_bounded(&mut client.log, format!("ocr skipped: {why}"));
                }
            },
            is_cancelled,
        )
    }

    /// Strict spoken response synthesis with explicit validation and cancellation.
    pub fn speak_text(
        &self,
        tts: &mut dyn TtsBackend,
        text: &str,
        cfg: &TtsConfig,
        secrets: &[&ApiKey],
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<TtsResult, TtsError> {
        if self.stopped || is_cancelled() {
            let _ = tts.stop();
            return Err(TtsError::Cancelled);
        }
        let req = TtsRequest::new(text);
        let clean = tts::validate_tts_call(&req, cfg, secrets)?;
        let sanitized_req = TtsRequest { text: clean, ..req };
        let stopped = self.stopped;
        tts.speak(&sanitized_req, cfg, &mut || stopped || is_cancelled())
    }

    /// Speak text using `tts`, falling back cleanly to text-only [`TtsResult`]
    /// if TTS is disabled, unconfigured, or hardware synthesis fails.
    pub fn speak_response_with_wait(
        &self,
        tts: &mut dyn TtsBackend,
        raw_text: &str,
        cfg: &TtsConfig,
        secrets: &[&ApiKey],
        wait_for_completion: bool,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> TtsResult {
        let stopped = self.stopped;
        tts::speak_with_fallback_with_wait(tts, raw_text, cfg, secrets, wait_for_completion, &mut || {
            stopped || is_cancelled()
        })
    }

    pub fn speak_response(
        &self,
        tts: &mut dyn TtsBackend,
        raw_text: &str,
        cfg: &TtsConfig,
        secrets: &[&ApiKey],
        is_cancelled: impl FnMut() -> bool,
    ) -> TtsResult {
        self.speak_response_with_wait(tts, raw_text, cfg, secrets, true, is_cancelled)
    }

    /// Speak only the safe, filtered user-facing summary of an [`OrchestrationResult`]
    /// (never speaking raw internal MCP payloads or secrets).
    pub fn speak_orchestration_summary(
        &self,
        tts: &mut dyn TtsBackend,
        res: &OrchestrationResult,
        cfg: &TtsConfig,
        secrets: &[&ApiKey],
        is_cancelled: impl FnMut() -> bool,
    ) -> TtsResult {
        self.speak_orchestration_summary_with_wait(tts, res, cfg, secrets, true, is_cancelled)
    }

    /// Non-blocking-capable variant of [`Self::speak_orchestration_summary`].
    pub fn speak_orchestration_summary_with_wait(
        &self,
        tts: &mut dyn TtsBackend,
        res: &OrchestrationResult,
        cfg: &TtsConfig,
        secrets: &[&ApiKey],
        wait_for_completion: bool,
        is_cancelled: impl FnMut() -> bool,
    ) -> TtsResult {
        let summary = tts::format_orchestration_speech_summary(res, secrets);
        self.speak_response_with_wait(tts, &summary, cfg, secrets, wait_for_completion, is_cancelled)
    }

    pub fn stop_speech(&self, tts: &mut dyn TtsBackend) -> Result<(), TtsError> {
        tts.stop()
    }

    /// Complete voice conversation turn:
    /// Microphone -> STT -> AI Orchestration -> Stage 5 Execution -> Safe TTS Response.
    #[allow(clippy::too_many_arguments)]
    pub fn run_voice_with_tts(
        &mut self,
        mic: &mut dyn MicCaptureBackend,
        stt_backend: &dyn SttBackend,
        ai_backend: &dyn AiProviderBackend,
        tts_backend: &mut dyn TtsBackend,
        mcp_hub: Option<&mut McpHub>,
        voice_opts: &VoiceTaskOptions,
        tts_cfg: &TtsConfig,
        on_stop_record: impl FnOnce() -> bool,
        is_cancelled: impl FnMut() -> bool,
    ) -> (VoiceCommandResult, TtsResult) {
        self.run_voice_with_tts_and_ocr(
            mic,
            stt_backend,
            ai_backend,
            tts_backend,
            mcp_hub,
            voice_opts,
            tts_cfg,
            on_stop_record,
            &mut |_| Ok(()),
            is_cancelled,
        )
    }

    /// Complete voice conversation turn with sanitized Private-mode OCR attachment
    /// after each captured frame (`LocalTransport` & `WsTransport` compatible).
    #[allow(clippy::too_many_arguments)]
    pub fn run_voice_with_tts_and_ocr(
        &mut self,
        mic: &mut dyn MicCaptureBackend,
        stt_backend: &dyn SttBackend,
        ai_backend: &dyn AiProviderBackend,
        tts_backend: &mut dyn TtsBackend,
        mcp_hub: Option<&mut McpHub>,
        voice_opts: &VoiceTaskOptions,
        tts_cfg: &TtsConfig,
        on_stop_record: impl FnOnce() -> bool,
        on_capture: &mut dyn FnMut(&mut Self) -> Result<(), String>,
        is_cancelled: impl FnMut() -> bool,
    ) -> (VoiceCommandResult, TtsResult) {
        self.run_voice_with_tts_ocr_and_confirm(
            mic,
            stt_backend,
            ai_backend,
            tts_backend,
            mcp_hub,
            voice_opts,
            tts_cfg,
            on_stop_record,
            on_capture,
            |_| false,
            |_, _| false,
            is_cancelled,
        )
    }

    /// Complete interactive voice conversation turn supporting live OCR attachment,
    /// interactive transcript confirmation, step-level sensitive-action confirmation,
    /// and lazy/fallback TTS spoken summaries.
    #[allow(clippy::too_many_arguments)]
    pub fn run_voice_with_tts_ocr_and_confirm(
        &mut self,
        mic: &mut dyn MicCaptureBackend,
        stt_backend: &dyn SttBackend,
        ai_backend: &dyn AiProviderBackend,
        tts_backend: &mut dyn TtsBackend,
        mcp_hub: Option<&mut McpHub>,
        voice_opts: &VoiceTaskOptions,
        tts_cfg: &TtsConfig,
        on_stop_record: impl FnOnce() -> bool,
        on_capture: &mut dyn FnMut(&mut Self) -> Result<(), String>,
        on_confirm_transcript: impl FnMut(&SttResult) -> bool,
        on_confirm_tool: impl FnMut(&str, &str) -> bool,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> (VoiceCommandResult, TtsResult) {
        let registry = Self::approved_tools();
        let voice_res = voice::run_voice_to_orchestration_with_confirm(
            self,
            mic,
            stt_backend,
            ai_backend,
            &registry,
            mcp_hub,
            voice_opts,
            on_stop_record,
            |client: &mut Self| {
                if !client.stopped
                    && client.guard.tripped().is_none()
                    && let Err(why) = on_capture(client)
                {
                    push_bounded(&mut client.log, format!("ocr skipped: {why}"));
                }
            },
            on_confirm_transcript,
            on_confirm_tool,
            &mut is_cancelled,
        );
        self.speak_voice_result(&voice_res, voice_opts, tts_backend, tts_cfg, is_cancelled)
    }

    /// Complete voice execution from an already captured [`RecordedAudio`] buffer
    /// (for interactive `/voice start` -> `/voice stop` workflows).
    #[allow(clippy::too_many_arguments)]
    pub fn finish_voice_with_tts_ocr_and_confirm(
        &mut self,
        audio: RecordedAudio,
        stt_backend: &dyn SttBackend,
        ai_backend: &dyn AiProviderBackend,
        tts_backend: &mut dyn TtsBackend,
        mcp_hub: Option<&mut McpHub>,
        voice_opts: &VoiceTaskOptions,
        tts_cfg: &TtsConfig,
        on_capture: &mut dyn FnMut(&mut Self) -> Result<(), String>,
        on_confirm_transcript: impl FnMut(&SttResult) -> bool,
        on_confirm_tool: impl FnMut(&str, &str) -> bool,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> (VoiceCommandResult, TtsResult) {
        let registry = Self::approved_tools();
        let voice_res = voice::finish_voice_to_orchestration(
            self,
            audio,
            stt_backend,
            ai_backend,
            &registry,
            mcp_hub,
            voice_opts,
            |client: &mut Self| {
                if !client.stopped
                    && client.guard.tripped().is_none()
                    && let Err(why) = on_capture(client)
                {
                    push_bounded(&mut client.log, format!("ocr skipped: {why}"));
                }
            },
            on_confirm_transcript,
            on_confirm_tool,
            &mut is_cancelled,
        );
        self.speak_voice_result(&voice_res, voice_opts, tts_backend, tts_cfg, is_cancelled)
    }

    fn speak_voice_result(
        &mut self,
        voice_res: &VoiceCommandResult,
        voice_opts: &VoiceTaskOptions,
        tts_backend: &mut dyn TtsBackend,
        tts_cfg: &TtsConfig,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> (VoiceCommandResult, TtsResult) {
        let mut secrets: Vec<&ApiKey> = Vec::new();
        if let Some(k) = voice_opts.ai.api_key.as_ref() {
            secrets.push(k);
        }
        if let Some(k) = voice_opts.stt.api_key.as_ref() {
            secrets.push(k);
        }
        if let Some(k) = tts_cfg.api_key.as_ref() {
            secrets.push(k);
        }

        let spoken_res = match &voice_res.status {
            VoicePipelineStatus::Executed(_) => {
                if let Some(orch) = &voice_res.orchestration {
                    self.speak_orchestration_summary_with_wait(
                        tts_backend,
                        orch,
                        tts_cfg,
                        &secrets,
                        false,
                        &mut is_cancelled,
                    )
                } else {
                    self.speak_response_with_wait(
                        tts_backend,
                        "Action finished.",
                        tts_cfg,
                        &secrets,
                        false,
                        &mut is_cancelled,
                    )
                }
            }
            VoicePipelineStatus::AwaitingTranscriptConfirmation => {
                let preview = voice_res
                    .recognized_text
                    .as_deref()
                    .unwrap_or("voice command");
                let prompt = format!("Please confirm voice command: {preview}");
                self.speak_response_with_wait(tts_backend, &prompt, tts_cfg, &secrets, false, &mut is_cancelled)
            }
            VoicePipelineStatus::VoiceFailed => {
                let err_msg = voice_res
                    .voice_error
                    .as_ref()
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "Voice command failed.".into());
                self.speak_response_with_wait(tts_backend, &err_msg, tts_cfg, &secrets, false, &mut is_cancelled)
            }
        };

        (voice_res.clone(), spoken_res)
    }

    fn send(&mut self, kind: &str, data: &impl Serialize) -> Result<(), String> {
        self.ids += 1;
        let text = encode(kind, self.session.as_deref(), self.now(), self.ids, data);
        self.t.send_text(text)
    }

    fn binding(&self) -> Option<TargetBinding> {
        self.cfg.scope.binding()
    }

    /// Send `session.create` and wait for `session.created`.
    pub fn start(&mut self, timeout: Duration) -> Result<SessionCreated, String> {
        let mut modes = vec![Mode::DryRun];
        if self.cfg.mode != Mode::DryRun {
            modes.push(self.cfg.mode);
        }
        let target_app = match &self.cfg.scope {
            CaptureScope::Private { name, .. } => Some(name.clone()),
            CaptureScope::FullScreen { .. } => None,
        };
        let mut capabilities = vec![CAPABILITIES[0].to_string()];
        if target_app.is_some() {
            capabilities.push(CAPABILITIES[1].to_string()); // element tables need a bound target
        }
        // The brain uses the first display until the frame metadata arrives.
        let mut displays = self.b.capture.displays();
        if self.cfg.platform.as_deref() == Some("windows")
            && let CaptureScope::Private { display, .. } = self.cfg.scope
            && let Some(index) = displays.iter().position(|d| d.id == display)
        {
            displays[..=index].rotate_right(1);
        }
        let create = SessionCreate {
            client: self.cfg.client_name.clone(),
            displays,
            modes,
            mode: self.cfg.mode,
            input_backend: if self.cfg.mode.posts_nothing() {
                "dry-run".into()
            } else {
                self.b.input.name().into()
            },
            target_app,
            capabilities,
            drive_consent: (self.cfg.mode == Mode::Drive).then_some(self.cfg.drive_consent),
            platform: self.cfg.platform.clone(),
        };
        self.send(ev::SESSION_CREATE, &create)?;
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(BrainEvent::SessionCreated(c)) = self.pump(deadline - Instant::now())? {
                return Ok(c);
            }
        }
        Err("no session.created from the brain".into())
    }

    pub fn send_text(&mut self, text: &str) -> Result<(), String> {
        self.send(ev::INPUT_TEXT_APPEND, &json!({ "text": text }))
    }

    /// Capture and send one frame if the scope allows it, then the target's
    /// element table (Private mode). Returns whether a frame was sent.
    pub fn capture_once(&mut self) -> Result<bool, String> {
        if self.stopped || self.guard.tripped().is_some() {
            return Ok(false);
        }
        let display = self.cfg.scope.display();
        let bounds = self.b.capture.display_bounds(display).ok_or("unknown display")?;
        let windows = self.b.capture.windows();
        let plan = match privacy::plan_capture(&self.cfg.scope, bounds, &windows) {
            Ok(p) => p,
            Err(why) => {
                self.screen = None;
                push_bounded(&mut self.log, format!("no frame: {why:?}"));
                return Ok(false);
            }
        };
        let send_media = self.t.requires_media_frames();
        let frame = if send_media {
            self.b.capture.grab(display, &plan)?
        } else {
            self.b.capture.grab_local(display, &plan)?
        };
        if !self.guard.allow(frame.owner, self.b.probe.as_ref()) {
            let _ = self.b.capture.take_last_bgra();
            self.screen = None;
            push_bounded(
                &mut self.log,
                format!("capture stopped: {}", self.guard.tripped().unwrap_or("guard")),
            );
            return Ok(false);
        }
        self.seq += 1;
        let seq = self.seq;
        let size = [frame.width, frame.height];
        let private = plan.keep.is_some();
        if send_media {
            self.t
                .send_binary(media::encode(MediaKind::ScreenFrame, self.now(), seq, &frame.jpeg))?;
            let meta = FrameMeta {
                seq,
                width: frame.width,
                height: frame.height,
                display,
                scale: frame.width as f64 / plan.region[2],
                changed_rect: None,
                region: private.then_some(plan.region),
                windows: plan.windows,
            };
            self.send(ev::FRAME_META, &meta)?;
        }
        self.frames.push_back((
            seq,
            Mapping {
                region: plan.region,
                frame: size,
            },
        ));
        while self.frames.len() > KEEP_FRAMES {
            self.frames.pop_front();
        }
        if let Some(target) = self.binding() {
            self.send_table(target, display, seq, plan.region, size)?;
        } else {
            self.screen = Some(privacy::ScreenState::fullscreen(Some(seq), display, plan.region, size));
        }
        Ok(true)
    }

    fn send_table(
        &mut self,
        target: TargetBinding,
        display: u32,
        seq: u32,
        region: [f64; 4],
        size: [u32; 2],
    ) -> Result<(), String> {
        let tree = self.b.ax.tree(target, region, size)?;
        let state = privacy::ScreenState::private(Some(seq), display, target, region, size, &tree, Vec::new())?;
        let unchanged = self.last_table_size == Some(size)
            && self
                .tables
                .back()
                .is_some_and(|(_, prev)| prev == &state.uia_elements);
        if unchanged && let Some((table, _)) = self.tables.back() {
            let table = table.clone();
            self.screen = Some(state);
            if !self.t.requires_media_frames() {
                return Ok(());
            }
            return self.send(
                ev::AX_ELEMENTS,
                &AxElements {
                    table,
                    frame_seq: seq,
                    frame: size,
                    elements: None,
                    truncated: None,
                    unchanged: Some(true),
                },
            );
        }
        self.table_serial += 1;
        let table = format!("t{}", self.table_serial);
        let truncated = state.uia_truncated;
        let send_media = self.t.requires_media_frames();
        self.tables.push_back((table.clone(), state.uia_elements.clone()));
        while self.tables.len() > KEEP_TABLES {
            self.tables.pop_front();
        }
        self.last_table_size = Some(size);
        if !send_media {
            self.screen = Some(state);
            return Ok(());
        }
        let elements = state.uia_elements.clone();
        self.screen = Some(state);
        self.send(
            ev::AX_ELEMENTS,
            &AxElements {
                table,
                frame_seq: seq,
                frame: size,
                elements: Some(elements),
                truncated: truncated.then_some(true),
                unchanged: None,
            },
        )
    }

    /// Drain the single-use unmasked raw capture buffer (`bytes`, `width`, `height`, `owner`)
    /// retained during the latest local capture, if supported by the backend.
    pub fn take_last_capture_bgra(&mut self) -> Option<(Vec<u8>, u32, u32, Option<TargetBinding>)> {
        self.b.capture.take_last_bgra()
    }

    /// Strictly discover password-field bounding rectangles in frame pixels for the bound target.
    pub fn password_rects_strict(
        &self,
        target: TargetBinding,
        region: [f64; 4],
        frame: [u32; 2],
    ) -> Result<Vec<[i64; 4]>, String> {
        self.b.ax.password_rects_strict(target, region, frame)
    }

    /// Whether the bound target instance is still alive according to the OS probe.
    pub fn is_target_alive(&self, target: TargetBinding) -> bool {
        self.b.probe.start_time(target.pid) == Some(target.start_time)
    }

    /// Receive and handle at most one message.
    pub fn pump(&mut self, timeout: Duration) -> Result<Option<BrainEvent>, String> {
        let text = match self.t.recv(timeout)? {
            None | Some(Incoming::Binary(_)) => return Ok(None), // agent voice: not in this skeleton
            Some(Incoming::Closed) => return Err("brain closed the session".into()),
            Some(Incoming::Text(t)) => t,
        };
        let event = BrainEvent::parse(&text)?;
        self.handle(&event)?;
        Ok(Some(event))
    }

    fn handle(&mut self, event: &BrainEvent) -> Result<(), String> {
        match event {
            BrainEvent::SessionCreated(c) => self.session = Some(c.session.clone()),
            BrainEvent::Label(l) => push_bounded(&mut self.labels, l.label.clone()),
            BrainEvent::Say(s) => push_bounded(&mut self.said, s.text.clone()),
            BrainEvent::Error(e) => push_bounded(&mut self.log, format!("brain error {}: {}", e.code, e.message)),
            BrainEvent::Commands(c) => {
                let mut results: Vec<CommandResult> = Vec::new();
                for (i, cmd) in c.cmds.iter().enumerate() {
                    // In flight: this command and the ones after it.
                    self.in_flight = c.cmds[i..].iter().map(|c| c.cmd_id.clone()).collect();
                    // The user moves first: a takeover or Esc twice since the
                    // last command NACKs the rest, which then never run.
                    if self.poll_user()? != Decision::Ignore {
                        let at = self.now();
                        results.extend(c.cmds[i..].iter().map(|c| CommandResult {
                            cmd_id: c.cmd_id.clone(),
                            ok: false,
                            at,
                            error: Some("bad_command: interrupted by the user".into()),
                            observed: None,
                        }));
                        break;
                    }
                    results.push(self.execute(cmd));
                }
                self.in_flight.clear();
                for r in results.iter().cloned() {
                    push_bounded(&mut self.results, r);
                }
                self.send(ev::COMMAND_RESULTS, &CommandResults { results })?;
            }
            BrainEvent::ConfirmRequest(r) => {
                let approved = self.cfg.confirm == ConfirmPolicy::Approve && !self.stopped;
                push_bounded(&mut self.log, format!("confirm {:?}: {}", approved, r.summary));
                self.send(
                    ev::CONFIRM_REPLY,
                    &ConfirmReply {
                        confirm_id: r.confirm_id.clone(),
                        approved,
                    },
                )?;
            }
            BrainEvent::AxQuery(q) => {
                // Only the bound target's elements; without one, nothing (no other app is read).
                let (elements, frame) = match (self.binding(), self.frames.back().map(|(_, m)| *m)) {
                    (Some(target), Some(m)) => {
                        let tree = self.b.ax.tree(target, m.region, m.frame)?;
                        (privacy::element_table(&tree, target, m.frame).0, Some(m.frame))
                    }
                    _ => (Vec::new(), None),
                };
                let app = match &self.cfg.scope {
                    CaptureScope::Private { name, .. } => Some(name.clone()),
                    CaptureScope::FullScreen { .. } => None,
                };
                self.send(
                    ev::AX_RESULT,
                    &AxResult {
                        query_id: q.query_id.clone(),
                        app,
                        elements,
                        frame,
                    },
                )?;
            }
            BrainEvent::TaskUpdated(_) | BrainEvent::Other(_) => {}
        }
        Ok(())
    }

    fn execute(&mut self, c: &WireCommand) -> CommandResult {
        let outcome = self.run(c);
        let at = self.now();
        match outcome {
            Ok(observed) => CommandResult {
                cmd_id: c.cmd_id.clone(),
                ok: true,
                at,
                error: None,
                observed: Some(observed),
            },
            Err(error) => CommandResult {
                cmd_id: c.cmd_id.clone(),
                ok: false,
                at,
                error: Some(error),
                observed: None,
            },
        }
    }

    fn run(&mut self, c: &WireCommand) -> Result<Value, String> {
        if self.stopped {
            return Err("bad_command: stopped by the user".into());
        }
        let line = lines::parse(&c.line).map_err(|e| format!("bad_command: {e}"))?;
        if !line.posts_input() {
            return Ok(json!({ "via": "noop" }));
        }
        let target = self.binding();
        safety::check_mode(self.cfg.mode, c.mode, self.cfg.drive_consent, target.is_some())?;
        if line.is_element() {
            return self.run_element(c, &line);
        }
        if matches!(&line, Line::Release { key } if key == "all") {
            if self.cfg.mode == Mode::DryRun {
                return Ok(json!({ "via": "dry-run", "planned": ["release all"] }));
            }
            // The brain's own `release all` ends a drag where the pointer is.
            let released = self.release(false);
            let via = if self.cfg.mode == Mode::Background {
                "pid-events"
            } else {
                "hid-events"
            };
            return Ok(json!({ "via": via, "released": released }));
        }
        if let Line::Open { target } = &line {
            return self.open(target);
        }
        let seq = c.frame_seq.or(c.seq).ok_or("no_frame_mapping")?;
        let mapping = self
            .frames
            .iter()
            .find(|(s, _)| *s == seq)
            .map(|(_, m)| *m)
            .ok_or("no_frame_mapping")?;
        let events = plan::plan(&line, &mapping)?;
        if self.cfg.mode == Mode::DryRun {
            let planned: Vec<String> = events.iter().map(ToString::to_string).collect();
            return Ok(json!({ "via": "dry-run", "planned": planned }));
        }
        match self.b.input.post(&events, self.cfg.mode, target) {
            Ok(via) => Ok(json!({ "via": via })),
            Err(e) => {
                // Part of the events may have gone out: let go of anything
                // the agent still holds before reporting the failure.
                let released = self.release_input();
                if !released.is_empty() {
                    push_bounded(&mut self.log, format!("released after a failed post: {released:?}"));
                }
                Err(e)
            }
        }
    }

    /// Let go of every key and button the agent holds (drive mode), as a stop
    /// does: a held mouse button goes back to where it went down first.
    /// Returns the names released; a failure is logged, never fatal.
    pub fn release_input(&mut self) -> Vec<String> {
        self.release(true)
    }

    fn release(&mut self, back: bool) -> Vec<String> {
        if self.cfg.mode.posts_nothing() {
            return Vec::new();
        }
        let res = if back {
            self.b.input.let_go()
        } else {
            self.b.input.release_all()
        };
        match res {
            Ok(names) => names,
            Err(e) => {
                push_bounded(&mut self.log, format!("release failed: {e}"));
                Vec::new()
            }
        }
    }

    /// The OS user-input monitor, polled between brain messages and before
    /// every command.
    pub fn set_user_monitor(&mut self, monitor: UserMonitor) {
        self.monitor = Some(monitor);
    }

    /// Feed everything the user did since the last poll to the session.
    /// Returns the strongest decision (KillAll over Interrupt over Ignore).
    pub fn poll_user(&mut self) -> Result<Decision, String> {
        let events = match self.monitor.as_mut() {
            Some(m) => m(),
            None => return Ok(Decision::Ignore),
        };
        let mut strongest = Decision::Ignore;
        for e in events {
            match self.on_user_event(e)? {
                Decision::KillAll => strongest = Decision::KillAll,
                Decision::Interrupt if strongest == Decision::Ignore => strongest = Decision::Interrupt,
                _ => {}
            }
        }
        Ok(strongest)
    }

    /// `open "name"`: no input events. A session with a target app opens only
    /// that app (`Notepad` is `notepad.exe`). Dry-run plans it; backends that
    /// support safe launch (Windows) activate or start the validated binary.
    fn open(&mut self, name: &str) -> Result<Value, String> {
        let app = |s: &str| s.trim().to_lowercase().trim_end_matches(".exe").to_string();
        if let CaptureScope::Private { name: target, .. } = &self.cfg.scope
            && app(name) != app(target)
        {
            return Err("off_target_app".into());
        }
        if self.cfg.mode == Mode::DryRun {
            return Ok(json!({ "via": "dry-run", "planned": ["open"] }));
        }
        let target = self.binding();
        let via = self.b.input.open_app(name, self.cfg.mode, target)?;
        Ok(json!({ "via": via }))
    }

    fn run_element(&mut self, c: &WireCommand, line: &Line) -> Result<Value, String> {
        let target = self.binding().ok_or("no_target_app")?;
        let r = c.element.as_ref().ok_or("bad_command: element line without a table")?;
        let n = match line {
            Line::PressElement { n } | Line::TypeElement { n, .. } | Line::FocusElement { n } => *n,
            _ => unreachable!(),
        };
        if n != r.n {
            return Err("bad_command: element id differs from the table reference".into());
        }
        let (_, table) = self.tables.iter().find(|(t, _)| *t == r.table).ok_or("stale_target")?;
        let el = table.iter().find(|e| e.n == Some(n)).cloned().ok_or("stale_target")?;
        // Re-read: the element must still be there with the same role, name and frame.
        let m = self.frames.back().map(|(_, m)| *m).ok_or("no_frame_mapping")?;
        let tree = self.b.ax.tree(target, m.region, m.frame)?;
        let (now, _) = privacy::element_table(&tree, target, m.frame);
        let same = |e: &AxElement| {
            e.role == el.role
                && (
                    e.title.as_ref(),
                    e.label.as_ref(),
                    e.placeholder.as_ref(),
                    e.id.as_ref(),
                ) == (
                    el.title.as_ref(),
                    el.label.as_ref(),
                    el.placeholder.as_ref(),
                    el.id.as_ref(),
                )
                && (e.x - el.x).abs() <= 1
                && (e.y - el.y).abs() <= 1
                && (e.w - el.w).abs() <= 1
                && (e.h - el.h).abs() <= 1
        };
        let current = now.into_iter().find(same).ok_or("stale_target")?;
        let action = match line {
            Line::PressElement { .. } => AxAction::Press,
            Line::FocusElement { .. } => AxAction::Focus,
            Line::TypeElement { text, .. } => AxAction::Insert(text.clone()),
            _ => unreachable!(),
        };
        if current.enabled == Some(false) && action != AxAction::Focus {
            return Err("element_disabled".into());
        }
        let read_back = json!({ "role": current.role, "title": current.title, "label": current.label });
        if self.cfg.mode == Mode::DryRun {
            let verb = match action {
                AxAction::Press => "press",
                AxAction::Focus => "focus",
                AxAction::Insert(_) => "insert",
            };
            return Ok(json!({ "via": "dry-run", "planned": [format!("ax {verb} #{n}")], "element": read_back }));
        }
        let via = self.b.ax.act(target, &current, &action)?;
        Ok(json!({ "via": via, "element": read_back }))
    }

    /// Feed one user input event from the OS monitor. Esc twice stops the
    /// session for good; other user input NACKs what is in flight.
    ///
    /// Takeover follows the macOS client: it applies while commands are in
    /// flight or the agent holds a key or button, and not in background or
    /// guide mode (the user keeps working elsewhere there). Esc twice applies
    /// in every mode. Both let go of whatever the agent holds.
    pub fn on_user_event(&mut self, e: UserEvent) -> Result<Decision, String> {
        let interrupts = !matches!(self.cfg.mode, Mode::Background | Mode::Guide);
        let busy = interrupts && (!self.in_flight.is_empty() || !self.b.input.held().is_empty());
        let d = self.arbiter.observe(e, busy);
        let scope = match d {
            Decision::Ignore => return Ok(d),
            Decision::Interrupt => NackScope::UserInput,
            Decision::KillAll => {
                self.stopped = true;
                NackScope::Escape
            }
        };
        let released = self.release_input();
        let nack = InputNack {
            scope,
            cmd_ids: self.in_flight.clone(),
            released,
        };
        self.send(ev::INPUT_NACK, &nack)?;
        Ok(d)
    }

    /// `client.state` with the pointer and held keys. `frontmost` is the
    /// frontmost app instance; only the target's name is ever sent.
    pub fn send_state(
        &mut self,
        held: Vec<String>,
        pointer: Point,
        frontmost: Option<TargetBinding>,
    ) -> Result<(), String> {
        let state = ClientState {
            held,
            frontmost_app: privacy::frontmost_for_wire(frontmost, &self.cfg.scope),
            pointer,
            drive_consent: (self.cfg.mode == Mode::Drive).then_some(self.cfg.drive_consent),
        };
        self.send(ev::CLIENT_STATE, &state)
    }
}

impl<T: Transport> ExecutionHost for Client<T> {
    fn mode(&self) -> Mode {
        self.cfg.mode
    }
    fn confirm_policy(&self) -> ConfirmPolicy {
        self.cfg.confirm
    }
    fn set_confirm_policy(&mut self, policy: ConfirmPolicy) {
        self.cfg.confirm = policy;
    }
    fn drive_consent(&self) -> bool {
        self.cfg.drive_consent
    }
    fn scope(&self) -> &CaptureScope {
        &self.cfg.scope
    }
    fn is_stopped(&self) -> bool {
        self.stopped
    }
    fn guard_tripped(&self) -> Option<String> {
        self.guard.tripped().map(str::to_string)
    }
    fn poll_user_decision(&mut self) -> Result<Decision, String> {
        self.poll_user()
    }
    fn release_all_held(&mut self) -> Vec<String> {
        self.release_input()
    }
    fn probe_alive(&self, target: TargetBinding) -> bool {
        self.b.probe.start_time(target.pid) == Some(target.start_time)
    }
    fn window_on_screen(&self, target: TargetBinding) -> bool {
        self.b
            .capture
            .windows()
            .into_iter()
            .any(|w| w.owner == target && w.on_screen)
    }
    fn screen_state(&self) -> Option<&privacy::ScreenState> {
        self.screen.as_ref()
    }
    fn capture_screen(&mut self) -> Result<bool, String> {
        self.capture_once()
    }
    fn ground(&self, req: &grounding::GroundRequest) -> GroundOutcome {
        self.ground_element(req)
    }
    fn act_uia(
        &mut self,
        expected_frame_seq: u32,
        n: u32,
        expected: Option<&AxElement>,
        action: &AxAction,
    ) -> Result<&'static str, String> {
        let target = self.binding().ok_or("no_target_app")?;
        safety::check_mode(self.cfg.mode, None, self.cfg.drive_consent, true)?;
        let cached = {
            let state = self.screen.as_ref().ok_or("stale_target: no screen state")?;
            grounding::validate_uia_reference(state, expected_frame_seq, n, expected, self.b.probe.as_ref())
                .map_err(|e| format!("stale_target: {e}"))?
                .clone()
        };
        let m = self.frames.back().map(|(_, m)| *m).ok_or("no_frame_mapping")?;
        let tree = self.b.ax.tree(target, m.region, m.frame)?;
        let (now, _) = privacy::element_table(&tree, target, m.frame);
        let current = now
            .into_iter()
            .find(|e| {
                e.role == cached.role
                    && (
                        e.title.as_ref(),
                        e.label.as_ref(),
                        e.placeholder.as_ref(),
                        e.id.as_ref(),
                    ) == (
                        cached.title.as_ref(),
                        cached.label.as_ref(),
                        cached.placeholder.as_ref(),
                        cached.id.as_ref(),
                    )
                    && (e.x - cached.x).abs() <= 1
                    && (e.y - cached.y).abs() <= 1
                    && (e.w - cached.w).abs() <= 1
                    && (e.h - cached.h).abs() <= 1
            })
            .ok_or_else(|| "stale_target: element changed or vanished".to_string())?;
        if current.enabled == Some(false) && *action != AxAction::Focus {
            return Err("element_disabled".into());
        }
        if self.cfg.mode == Mode::DryRun {
            return Ok("dry-run");
        }
        self.b.ax.act(target, &current, action)
    }
    fn post_planned_type(&mut self, text: &str) -> Result<&'static str, String> {
        let target = self.binding();
        safety::check_mode(self.cfg.mode, None, self.cfg.drive_consent, target.is_some())?;
        let m = self.frames.back().map(|(_, m)| *m).ok_or("no_frame_mapping")?;
        let events = plan::plan(&Line::Type { text: text.to_string() }, &m)?;
        if self.cfg.mode == Mode::DryRun {
            return Ok("dry-run");
        }
        match self.b.input.post(&events, self.cfg.mode, target) {
            Ok(via) => Ok(via),
            Err(e) => {
                let _ = self.release_input();
                Err(e)
            }
        }
    }
    fn post_planned_keys(&mut self, keys: &[String]) -> Result<&'static str, String> {
        let target = self.binding();
        safety::check_mode(self.cfg.mode, None, self.cfg.drive_consent, target.is_some())?;
        let m = self.frames.back().map(|(_, m)| *m).ok_or("no_frame_mapping")?;
        let events = plan::plan(&Line::Press { keys: keys.to_vec() }, &m)?;
        if self.cfg.mode == Mode::DryRun {
            return Ok("dry-run");
        }
        match self.b.input.post(&events, self.cfg.mode, target) {
            Ok(via) => Ok(via),
            Err(e) => {
                let _ = self.release_input();
                Err(e)
            }
        }
    }
    fn post_ocr_coordinate(&mut self, visual: &VisualTarget, confirmed: bool) -> Result<&'static str, String> {
        let target = self.binding().ok_or("no_target_app")?;
        let verified = self.authorize_ocr_coordinate(visual, self.cfg.mode, confirmed)?;
        let m = self.frames.back().map(|(_, m)| *m).ok_or("no_frame_mapping")?;
        let events = plan::plan(&verified.line, &m)?;
        match self.b.input.post(&events, self.cfg.mode, Some(target)) {
            Ok(via) => Ok(via),
            Err(e) => {
                let _ = self.release_input();
                Err(e)
            }
        }
    }
    fn open_app(&mut self, app: &str) -> Result<&'static str, String> {
        let target = self.binding();
        safety::check_mode(self.cfg.mode, None, self.cfg.drive_consent, target.is_some())?;
        let val = self.open(app)?;
        Ok(match val.get("via").and_then(|v| v.as_str()) {
            Some("dry-run") => "dry-run",
            Some("hid-events") => "hid-events",
            _ => "pid-events",
        })
    }
}

/// Exit, an error or a panic: never leave a key or button down.
impl<T: Transport> Drop for Client<T> {
    fn drop(&mut self) {
        let _ = self.release_input();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fakes;
    use crate::privacy::{AxNode, CaptureScope, TargetBinding};
    use crate::transport::LocalTransport;

    #[test]
    fn perf05_push_bounded_caps_history_and_retains_latest_entries() {
        let mut buf = Vec::new();
        for i in 0..250usize {
            push_bounded(&mut buf, i);
        }
        assert_eq!(buf.len(), MAX_CLIENT_HISTORY);
        assert_eq!(buf.first(), Some(&50));
        assert_eq!(buf.last(), Some(&249));
    }

    #[test]
    fn perf05_unchanged_table_reuses_cached_elements_without_incrementing_serial() {
        let target = TargetBinding { pid: 100, start_time: 1 };
        let (backends, h) = fakes::backends(Some(target));
        *h.tree.borrow_mut() = vec![AxNode {
            role: "button".into(),
            title: Some("Apply".into()),
            enabled: true,
            owner: Some(target),
            rect: [10, 10, 80, 30],
            ..Default::default()
        }];
        let mut cfg = ClientConfig::new("perf-test");
        cfg.scope = CaptureScope::Private {
            display: 1,
            binding: target,
            name: "Fake".into(),
        };
        let mut client = Client::new(cfg, LocalTransport::new(), backends);
        assert!(client.capture_once().unwrap());
        assert_eq!(client.table_serial, 1);
        assert_eq!(client.screen_state().unwrap().uia_elements.len(), 1);
        assert!(client.capture_once().unwrap());
        assert_eq!(client.table_serial, 1, "unchanged UIA table must reuse existing table serial");
        assert_eq!(client.screen_state().unwrap().frame_seq, Some(2));
        assert_eq!(client.screen_state().unwrap().uia_elements.len(), 1);
    }
}
