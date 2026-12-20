//! Stage 6.5 Voice Input and Speech-to-Text (Fast MVP).
//!
//! Provides OS-neutral push-to-talk audio configuration/bounds, modular
//! [`MicCaptureBackend`] and [`SttBackend`] traits, strict STT response
//! parsing/redaction, an optional Python `freefall.audio.stt_bridge` subprocess
//! backend reusing `src/freefall/audio/stt.py`, and safe voice-to-AI
//! orchestration helpers that reuse Stage 5 + Stage 6.1-6.4 without bypassing
//! `SafetyGate`, `FrameGuard`, or user confirmations.

use std::fmt;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::json;

use crate::ai_provider::{AiProviderBackend, AiProviderConfig, ApiKey, sanitize_ai_screen_summary, scrub_credentials, validate_endpoint};
use crate::mcp_client::McpHub;
use crate::task_executor::ExecutionHost;
use crate::task_planner::sanitize_untrusted_text;
use crate::tool_orchestrator::{
    self, OrchestrationOptions, OrchestrationResult, OrchestrationStatus, ToolRegistry,
};

pub const DEFAULT_SAMPLE_RATE_HZ: u32 = 16_000;
pub const MIN_SAMPLE_RATE_HZ: u32 = 8_000;
pub const MAX_SAMPLE_RATE_HZ: u32 = 48_000;
pub const DEFAULT_CHANNELS: u16 = 1;
pub const DEFAULT_BITS_PER_SAMPLE: u16 = 16;
pub const DEFAULT_RECORDING_DURATION: Duration = Duration::from_secs(30);
pub const MAX_RECORDING_DURATION_CAP: Duration = Duration::from_secs(60);
pub const DEFAULT_AUDIO_BUFFER_BYTES: usize = 16_000 * 2 * 30; // 30s @ 16kHz mono PCM16
pub const MAX_AUDIO_BUFFER_CAP_BYTES: usize = 2 * 1024 * 1024; // 2 MiB hard cap
pub const DEFAULT_STT_TIMEOUT: Duration = Duration::from_secs(20);
pub const MAX_STT_TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_STT_RESPONSE_BYTES: usize = 16 * 1024;
pub const MAX_RECOGNIZED_TEXT_CHARS: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceError {
    MicUnavailable(String),
    PermissionDenied(String),
    InvalidAudioConfig(String),
    EmptyAudio,
    SpeechNotRecognized,
    UnsupportedAudioFormat(String),
    OversizedAudio { actual_bytes: usize, max_bytes: usize },
    RecordingCancelled,
    SttUnavailable(String),
    CloudConsentRequired,
    MissingApiKey(&'static str),
    Timeout(String),
    InvalidSttResponse(String),
}

impl fmt::Display for VoiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VoiceError::MicUnavailable(why) => write!(f, "microphone unavailable: {why}"),
            VoiceError::PermissionDenied(why) => write!(f, "microphone permission denied: {why}"),
            VoiceError::InvalidAudioConfig(why) => write!(f, "invalid audio config: {why}"),
            VoiceError::EmptyAudio => write!(f, "empty audio recording"),
            VoiceError::SpeechNotRecognized => write!(f, "speech not recognized"),
            VoiceError::UnsupportedAudioFormat(why) => write!(f, "unsupported audio format: {why}"),
            VoiceError::OversizedAudio {
                actual_bytes,
                max_bytes,
            } => write!(f, "audio size {actual_bytes} bytes exceeds limit ({max_bytes})"),
            VoiceError::RecordingCancelled => write!(f, "voice recording cancelled"),
            VoiceError::SttUnavailable(why) => write!(f, "STT provider unavailable: {why}"),
            VoiceError::CloudConsentRequired => {
                write!(f, "explicit cloud STT consent is required before sending audio off-device")
            }
            VoiceError::MissingApiKey(var) => write!(f, "missing STT API key (set {var})"),
            VoiceError::Timeout(why) => write!(f, "STT request timed out: {why}"),
            VoiceError::InvalidSttResponse(why) => write!(f, "invalid STT response: {why}"),
        }
    }
}

/// Push-to-talk audio capture configuration. Continuous recording and disk
/// retention are disabled by default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioCaptureConfig {
    pub sample_rate_hz: u32,
    pub channels: u16,
    pub bits_per_sample: u16,
    pub max_duration: Duration,
    pub max_bytes: usize,
    /// Must be explicitly granted before opening a microphone.
    pub microphone_consent: bool,
    /// Disabled by default: never persist raw microphone audio permanently.
    pub save_recordings: bool,
}

impl Default for AudioCaptureConfig {
    fn default() -> Self {
        AudioCaptureConfig {
            sample_rate_hz: DEFAULT_SAMPLE_RATE_HZ,
            channels: DEFAULT_CHANNELS,
            bits_per_sample: DEFAULT_BITS_PER_SAMPLE,
            max_duration: DEFAULT_RECORDING_DURATION,
            max_bytes: DEFAULT_AUDIO_BUFFER_BYTES,
            microphone_consent: false,
            save_recordings: false,
        }
    }
}

impl AudioCaptureConfig {
    pub fn validate(&self) -> Result<(), VoiceError> {
        if !self.microphone_consent {
            return Err(VoiceError::PermissionDenied(
                "explicit microphone access consent is required".into(),
            ));
        }
        if self.save_recordings {
            return Err(VoiceError::InvalidAudioConfig(
                "saving voice recordings permanently is disabled by policy".into(),
            ));
        }
        if !(MIN_SAMPLE_RATE_HZ..=MAX_SAMPLE_RATE_HZ).contains(&self.sample_rate_hz) {
            return Err(VoiceError::UnsupportedAudioFormat(format!(
                "sample rate {} Hz outside supported range {}..={}",
                self.sample_rate_hz, MIN_SAMPLE_RATE_HZ, MAX_SAMPLE_RATE_HZ
            )));
        }
        if self.channels != 1 || self.bits_per_sample != 16 {
            return Err(VoiceError::UnsupportedAudioFormat(format!(
                "only mono 16-bit PCM is supported (got {}ch {}bit)",
                self.channels, self.bits_per_sample
            )));
        }
        if self.max_duration.is_zero() || self.max_duration > MAX_RECORDING_DURATION_CAP {
            return Err(VoiceError::InvalidAudioConfig(
                "recording duration limit must be between 1ms and 60s".into(),
            ));
        }
        if self.max_bytes == 0 || self.max_bytes > MAX_AUDIO_BUFFER_CAP_BYTES {
            return Err(VoiceError::InvalidAudioConfig(format!(
                "max audio buffer must be 1..={MAX_AUDIO_BUFFER_CAP_BYTES} bytes"
            )));
        }
        Ok(())
    }
}

/// Captured in-memory PCM16LE mono audio clip. Zeroed on drop so raw audio
/// buffers do not linger unnecessarily in memory.
#[derive(Clone, PartialEq, Eq)]
pub struct RecordedAudio {
    pub pcm16_le: Vec<u8>,
    pub sample_rate_hz: u32,
    pub channels: u16,
    pub bits_per_sample: u16,
    pub duration: Duration,
}

impl fmt::Debug for RecordedAudio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordedAudio")
            .field("bytes", &self.pcm16_le.len())
            .field("sample_rate_hz", &self.sample_rate_hz)
            .field("channels", &self.channels)
            .field("duration", &self.duration)
            .finish()
    }
}

impl Drop for RecordedAudio {
    fn drop(&mut self) {
        crate::ai_provider::volatile_zero_bytes(&mut self.pcm16_le);
    }
}

impl RecordedAudio {
    pub fn validate(&self, max_bytes: usize, max_duration: Duration) -> Result<(), VoiceError> {
        if !(MIN_SAMPLE_RATE_HZ..=MAX_SAMPLE_RATE_HZ).contains(&self.sample_rate_hz)
            || self.channels != 1
            || self.bits_per_sample != 16
        {
            return Err(VoiceError::UnsupportedAudioFormat(
                "audio must be mono 16-bit PCM (8..=48 kHz)".into(),
            ));
        }
        if self.pcm16_le.is_empty() {
            return Err(VoiceError::EmptyAudio);
        }
        if self.pcm16_le.len() % 2 != 0 {
            return Err(VoiceError::UnsupportedAudioFormat(
                "PCM16 buffer byte length must be even".into(),
            ));
        }
        if self.pcm16_le.len() > max_bytes || self.pcm16_le.len() > MAX_AUDIO_BUFFER_CAP_BYTES {
            return Err(VoiceError::OversizedAudio {
                actual_bytes: self.pcm16_le.len(),
                max_bytes: max_bytes.min(MAX_AUDIO_BUFFER_CAP_BYTES),
            });
        }
        if self.duration > max_duration || self.duration > MAX_RECORDING_DURATION_CAP {
            return Err(VoiceError::OversizedAudio {
                actual_bytes: self.pcm16_le.len(),
                max_bytes,
            });
        }
        Ok(())
    }
}

/// Hardware or mock push-to-talk microphone capture seam.
pub trait MicCaptureBackend {
    fn is_available(&self) -> Result<Vec<String>, VoiceError>;
    fn start_recording(&mut self, cfg: &AudioCaptureConfig) -> Result<(), VoiceError>;
    fn stop_recording(&mut self) -> Result<RecordedAudio, VoiceError>;
    fn cancel_recording(&mut self);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordingState {
    Idle,
    Recording,
}

/// Explicit start/stop push-to-talk wrapper ensuring single active recording,
/// size/duration checks, and cancellation cleanup.
pub struct PushToTalkSession {
    cfg: AudioCaptureConfig,
    state: RecordingState,
    started_at: Option<Instant>,
}

impl PushToTalkSession {
    pub fn new(cfg: AudioCaptureConfig) -> Result<Self, VoiceError> {
        cfg.validate()?;
        Ok(PushToTalkSession {
            cfg,
            state: RecordingState::Idle,
            started_at: None,
        })
    }

    pub fn state(&self) -> RecordingState {
        self.state
    }

    pub fn start(&mut self, mic: &mut dyn MicCaptureBackend) -> Result<(), VoiceError> {
        self.cfg.validate()?;
        if self.state != RecordingState::Idle {
            return Err(VoiceError::InvalidAudioConfig("recording is already active".into()));
        }
        let devs = mic.is_available()?;
        if devs.is_empty() {
            return Err(VoiceError::MicUnavailable("no active microphone devices detected".into()));
        }
        mic.start_recording(&self.cfg)?;
        self.state = RecordingState::Recording;
        self.started_at = Some(Instant::now());
        Ok(())
    }

    pub fn stop(&mut self, mic: &mut dyn MicCaptureBackend, cancelled: bool) -> Result<RecordedAudio, VoiceError> {
        if self.state != RecordingState::Recording {
            return Err(VoiceError::InvalidAudioConfig("no active recording to stop".into()));
        }
        self.state = RecordingState::Idle;
        self.started_at = None;
        if cancelled {
            mic.cancel_recording();
            return Err(VoiceError::RecordingCancelled);
        }
        let audio = mic.stop_recording()?;
        audio.validate(self.cfg.max_bytes, self.cfg.max_duration)?;
        Ok(audio)
    }

    pub fn cancel(&mut self, mic: &mut dyn MicCaptureBackend) {
        self.state = RecordingState::Idle;
        self.started_at = None;
        mic.cancel_recording();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SttProviderKind {
    OpenAi,
    Gemini,
    WhisperLocal,
    Fake,
}

impl SttProviderKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "openai" => Some(SttProviderKind::OpenAi),
            "gemini" => Some(SttProviderKind::Gemini),
            "whisper-local" | "whisper_local" | "local" => Some(SttProviderKind::WhisperLocal),
            "fake" => Some(SttProviderKind::Fake),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SttProviderKind::OpenAi => "openai",
            SttProviderKind::Gemini => "gemini",
            SttProviderKind::WhisperLocal => "whisper-local",
            SttProviderKind::Fake => "fake",
        }
    }

    pub fn default_model(self) -> &'static str {
        match self {
            SttProviderKind::OpenAi => "gpt-4o-mini-transcribe",
            SttProviderKind::Gemini => "gemini-2.5-flash",
            SttProviderKind::WhisperLocal => "whisper-1",
            SttProviderKind::Fake => "",
        }
    }

    pub fn default_endpoint(self) -> &'static str {
        match self {
            SttProviderKind::OpenAi => "https://api.openai.com/v1",
            SttProviderKind::Gemini => "https://generativelanguage.googleapis.com/v1beta",
            SttProviderKind::WhisperLocal => "http://127.0.0.1:8080/v1",
            SttProviderKind::Fake => "http://127.0.0.1",
        }
    }

    pub fn requires_cloud_consent(self) -> bool {
        matches!(self, SttProviderKind::OpenAi | SttProviderKind::Gemini)
    }

    pub fn primary_env_var(self) -> Option<&'static str> {
        match self {
            SttProviderKind::OpenAi => Some("OPENAI_API_KEY"),
            SttProviderKind::Gemini => Some("GEMINI_API_KEY"),
            SttProviderKind::WhisperLocal | SttProviderKind::Fake => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SttConfig {
    pub provider: SttProviderKind,
    pub model: String,
    pub endpoint: Option<String>,
    pub api_key: Option<ApiKey>,
    pub language: Option<String>,
    pub timeout: Duration,
    /// Must be true to upload microphone audio to cloud providers (`OpenAi`/`Gemini`).
    pub cloud_consent: bool,
    pub python_bin: Option<String>,
}

impl SttConfig {
    pub fn new(provider: SttProviderKind) -> Self {
        SttConfig {
            provider,
            model: provider.default_model().into(),
            endpoint: None,
            api_key: None,
            language: None,
            timeout: DEFAULT_STT_TIMEOUT,
            cloud_consent: false,
            python_bin: None,
        }
    }

    pub fn effective_endpoint(&self) -> &str {
        self.endpoint
            .as_deref()
            .filter(|e| !e.trim().is_empty())
            .unwrap_or_else(|| self.provider.default_endpoint())
    }

    pub fn validate(&self) -> Result<(), VoiceError> {
        if self.timeout.is_zero() || self.timeout > MAX_STT_TIMEOUT {
            return Err(VoiceError::Timeout("STT timeout must be between 1ms and 60s".into()));
        }
        if let Some(lang) = &self.language {
            let l = lang.trim();
            if !l.is_empty() && (l.len() > 8 || !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')) {
                return Err(VoiceError::InvalidAudioConfig(format!("invalid STT language code {l:?}")));
            }
        }
        let ep = self.effective_endpoint();
        if self.provider == SttProviderKind::WhisperLocal {
            let low = ep.trim().to_ascii_lowercase();
            let valid_loopback = (low.starts_with("http://127.0.0.1") || low.starts_with("http://[::1]"))
                && !low.contains('@');
            if !valid_loopback {
                return Err(VoiceError::SttUnavailable(
                    "whisper-local STT endpoint must target literal loopback 127.0.0.1 or [::1]".into(),
                ));
            }
        } else if self.provider != SttProviderKind::Fake {
            validate_endpoint(ep).map_err(|e| VoiceError::SttUnavailable(e.to_string()))?;
        }

        if self.provider.requires_cloud_consent() {
            if !self.cloud_consent {
                return Err(VoiceError::CloudConsentRequired);
            }
            if self.api_key.is_none()
                && let Some(var) = self.provider.primary_env_var()
            {
                return Err(VoiceError::MissingApiKey(var));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SttResult {
    pub text: String,
    pub confidence: Option<f32>,
    pub language: Option<String>,
    pub provider: String,
}

pub trait SttBackend {
    fn transcribe(&self, audio: &RecordedAudio, cfg: &SttConfig) -> Result<SttResult, VoiceError>;

    /// Cancel-aware transcription; subprocess backends should terminate the child
    /// process immediately if `is_cancelled()` fires.
    fn transcribe_with_cancel(
        &self,
        audio: &RecordedAudio,
        cfg: &SttConfig,
        _is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<SttResult, VoiceError> {
        self.transcribe(audio, cfg)
    }
}

#[derive(Debug, Deserialize)]
struct WireSttPayload {
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    text: String,
    #[serde(default)]
    confidence: Option<f32>,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    provider: String,
    #[serde(default)]
    error_kind: String,
    #[serde(default)]
    message: String,
}

/// Parse and sanitize an STT response payload, rejecting empty/unrecognized
/// speech, invalid confidences, oversized payloads, or prompt-injection markers.
pub fn parse_stt_response(raw: &str, key: Option<&ApiKey>) -> Result<SttResult, VoiceError> {
    let scrubbed = scrub_credentials(raw, key);
    if scrubbed.trim().is_empty() || scrubbed.len() > MAX_STT_RESPONSE_BYTES {
        return Err(VoiceError::InvalidSttResponse(
            "empty or oversized STT JSON response".into(),
        ));
    }
    let wire: WireSttPayload = serde_json::from_str(scrubbed.trim())
        .map_err(|e| VoiceError::InvalidSttResponse(format!("malformed STT JSON: {e}")))?;

    if wire.ok == Some(false) {
        let msg = scrub_credentials(&wire.message, key);
        return match wire.error_kind.as_str() {
            "missing_api_key" => Err(VoiceError::SttUnavailable(msg)),
            "timeout" => Err(VoiceError::Timeout(msg)),
            "empty_audio" => Err(VoiceError::EmptyAudio),
            "speech_not_recognized" => Err(VoiceError::SpeechNotRecognized),
            "cloud_consent_required" => Err(VoiceError::CloudConsentRequired),
            "unsupported_audio" => Err(VoiceError::UnsupportedAudioFormat(msg)),
            "invalid_response" => Err(VoiceError::InvalidSttResponse(msg)),
            _ => Err(VoiceError::SttUnavailable(msg)),
        };
    }

    if let Some(conf) = wire.confidence
        && (!conf.is_finite() || !(0.0..=1.0).contains(&conf))
    {
        return Err(VoiceError::InvalidSttResponse(format!(
            "confidence score {conf} out of [0.0, 1.0] range"
        )));
    }

    if wire.text.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{FEFF}')
    }) {
        return Err(VoiceError::InvalidSttResponse(
            "STT output contained control or bidi characters".into(),
        ));
    }
    let cleaned_text = sanitize_ai_screen_summary(&wire.text)
        .chars()
        .take(MAX_RECOGNIZED_TEXT_CHARS)
        .collect::<String>();
    if cleaned_text.trim().is_empty() {
        return Err(VoiceError::SpeechNotRecognized);
    }

    Ok(SttResult {
        text: cleaned_text,
        confidence: wire.confidence,
        language: wire
            .language
            .map(|l| sanitize_untrusted_text(&l))
            .filter(|l| !l.is_empty()),
        provider: sanitize_untrusted_text(&wire.provider),
    })
}

/// Subprocess bridge delegating STT transcription to Python `freefall.audio.stt_bridge`,
/// reusing Freefall's `OpenAITranscription`, `GeminiTranscription`, `LocalWhisper`,
/// and `FakeSTT` without adding Rust HTTP/multipart crates.
#[derive(Debug, Default, Clone, Copy)]
pub struct PythonSttBackend;

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn run_python_stt(
    audio: &RecordedAudio,
    cfg: &SttConfig,
    is_cancelled: &mut dyn FnMut() -> bool,
) -> Result<SttResult, VoiceError> {
    if is_cancelled() {
        return Err(VoiceError::RecordingCancelled);
    }
    cfg.validate()?;
    audio.validate(MAX_AUDIO_BUFFER_CAP_BYTES, MAX_RECORDING_DURATION_CAP)?;

    let python = crate::transport::resolve_python_executable(cfg.python_bin.as_deref())
        .map_err(VoiceError::SttUnavailable)?;

    let pcm_hex = encode_hex_lower(&audio.pcm16_le);
    let spec = if cfg.model.trim().is_empty() {
        cfg.provider.as_str().to_string()
    } else {
        format!("{}:{}", cfg.provider.as_str(), cfg.model.trim())
    };
    let payload = json!({
        "stt_spec": spec,
        "pcm16_hex": pcm_hex,
        "sample_rate_hz": audio.sample_rate_hz,
        "language": cfg.language.as_deref().unwrap_or(""),
        "endpoint": cfg.effective_endpoint(),
        "timeout_s": cfg.timeout.as_secs_f64(),
        "cloud_consent": cfg.cloud_consent,
    });

    let mut cmd = Command::new(&python);
    cmd.arg("-m")
        .arg("freefall.audio.stt_bridge")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let (Some(var), Some(key)) = (cfg.provider.primary_env_var(), cfg.api_key.as_ref()) {
        cmd.env(var, key.as_str());
    }

    let key_opt = cfg.api_key.as_ref();
    let mut child = cmd
        .spawn()
        .map_err(|e| VoiceError::SttUnavailable(scrub_credentials(&format!("spawn failed: {e}"), key_opt)))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload.to_string().as_bytes())
            .map_err(|e| VoiceError::SttUnavailable(scrub_credentials(&e.to_string(), key_opt)))?;
    }

    let start = Instant::now();
    let limit = cfg.timeout + Duration::from_secs(2);
    loop {
        if is_cancelled() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(VoiceError::RecordingCancelled);
        }
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > limit => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(VoiceError::Timeout(format!(
                    "STT bridge timed out after {:.1}s",
                    cfg.timeout.as_secs_f64()
                )));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(VoiceError::SttUnavailable(scrub_credentials(&e.to_string(), key_opt))),
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|e| VoiceError::SttUnavailable(scrub_credentials(&e.to_string(), key_opt)))?;
    if !output.status.success() {
        let err = scrub_credentials(&String::from_utf8_lossy(&output.stderr), key_opt);
        return Err(VoiceError::SttUnavailable(format!("stt_bridge exited {}: {err}", output.status)));
    }
    parse_stt_response(&String::from_utf8_lossy(&output.stdout), key_opt)
}

impl SttBackend for PythonSttBackend {
    fn transcribe(&self, audio: &RecordedAudio, cfg: &SttConfig) -> Result<SttResult, VoiceError> {
        run_python_stt(audio, cfg, &mut || false)
    }

    fn transcribe_with_cancel(
        &self,
        audio: &RecordedAudio,
        cfg: &SttConfig,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<SttResult, VoiceError> {
        run_python_stt(audio, cfg, is_cancelled)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoicePipelineStatus {
    Executed(OrchestrationStatus),
    AwaitingTranscriptConfirmation,
    VoiceFailed,
}

#[derive(Debug, Clone)]
pub struct VoiceTaskOptions {
    pub capture: AudioCaptureConfig,
    pub stt: SttConfig,
    pub ai: AiProviderConfig,
    pub orchestration: OrchestrationOptions,
    /// When true, pause after STT and expose `recognized_text` for confirmation
    /// before AI planning/execution unless `transcript_confirmed` is set.
    pub require_transcript_confirmation: bool,
    pub transcript_confirmed: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VoiceCommandResult {
    pub status: VoicePipelineStatus,
    pub recognized_text: Option<String>,
    pub confidence: Option<f32>,
    pub language: Option<String>,
    pub stt_provider: Option<String>,
    pub orchestration: Option<OrchestrationResult>,
    pub voice_error: Option<VoiceError>,
    pub needs_user_intervention: bool,
}

fn voice_error_result(err: VoiceError) -> VoiceCommandResult {
    VoiceCommandResult {
        status: VoicePipelineStatus::VoiceFailed,
        recognized_text: None,
        confidence: None,
        language: None,
        stt_provider: None,
        orchestration: None,
        voice_error: Some(err),
        needs_user_intervention: true,
    }
}

/// Push-to-talk capture -> bounded audio validation -> STT -> safe Stage 6.3/6.4/Stage 5 execution.
/// Audio buffers are dropped/zeroed immediately after STT; no OS action ever runs from raw audio.
#[allow(clippy::too_many_arguments)]
pub fn run_voice_to_orchestration<H: ExecutionHost>(
    host: &mut H,
    mic: &mut dyn MicCaptureBackend,
    stt_backend: &dyn SttBackend,
    ai_backend: &dyn AiProviderBackend,
    registry: &ToolRegistry,
    mcp_hub: Option<&mut McpHub>,
    opts: &VoiceTaskOptions,
    on_stop_record: impl FnOnce() -> bool,
    on_captured: impl FnMut(&mut H),
    is_cancelled: impl FnMut() -> bool,
) -> VoiceCommandResult {
    run_voice_to_orchestration_with_confirm(
        host,
        mic,
        stt_backend,
        ai_backend,
        registry,
        mcp_hub,
        opts,
        on_stop_record,
        on_captured,
        |_| false,
        |_, _| false,
        is_cancelled,
    )
}

/// Interactive push-to-talk voice pipeline with transcript and per-tool confirmation hooks.
#[allow(clippy::too_many_arguments)]
pub fn run_voice_to_orchestration_with_confirm<H: ExecutionHost>(
    host: &mut H,
    mic: &mut dyn MicCaptureBackend,
    stt_backend: &dyn SttBackend,
    ai_backend: &dyn AiProviderBackend,
    registry: &ToolRegistry,
    mcp_hub: Option<&mut McpHub>,
    opts: &VoiceTaskOptions,
    on_stop_record: impl FnOnce() -> bool,
    on_captured: impl FnMut(&mut H),
    on_confirm_transcript: impl FnMut(&SttResult) -> bool,
    on_confirm_tool: impl FnMut(&str, &str) -> bool,
    mut is_cancelled: impl FnMut() -> bool,
) -> VoiceCommandResult {
    if is_cancelled() || host.is_stopped() {
        return voice_error_result(VoiceError::RecordingCancelled);
    }
    if let Err(err) = opts.stt.validate() {
        return voice_error_result(err);
    }

    let mut ptt = match PushToTalkSession::new(opts.capture.clone()) {
        Ok(s) => s,
        Err(err) => return voice_error_result(err),
    };
    if let Err(err) = ptt.start(mic) {
        return voice_error_result(err);
    }

    let stop_cancelled = on_stop_record() || is_cancelled() || host.is_stopped();
    let audio = match ptt.stop(mic, stop_cancelled) {
        Ok(a) => a,
        Err(err) => return voice_error_result(err),
    };

    finish_voice_to_orchestration(
        host,
        audio,
        stt_backend,
        ai_backend,
        registry,
        mcp_hub,
        opts,
        on_captured,
        on_confirm_transcript,
        on_confirm_tool,
        is_cancelled,
    )
}

/// Execute STT -> transcript validation/confirmation -> AI orchestration on an
/// already captured [`RecordedAudio`] buffer (dropping and zeroing audio right after STT).
#[allow(clippy::too_many_arguments)]
pub fn finish_voice_to_orchestration<H: ExecutionHost>(
    host: &mut H,
    audio: RecordedAudio,
    stt_backend: &dyn SttBackend,
    ai_backend: &dyn AiProviderBackend,
    registry: &ToolRegistry,
    mcp_hub: Option<&mut McpHub>,
    opts: &VoiceTaskOptions,
    on_captured: impl FnMut(&mut H),
    mut on_confirm_transcript: impl FnMut(&SttResult) -> bool,
    on_confirm_tool: impl FnMut(&str, &str) -> bool,
    mut is_cancelled: impl FnMut() -> bool,
) -> VoiceCommandResult {
    if is_cancelled() || host.is_stopped() {
        drop(audio);
        return voice_error_result(VoiceError::RecordingCancelled);
    }
    if let Err(err) = opts.stt.validate() {
        drop(audio);
        return voice_error_result(err);
    }

    let stt_res = stt_backend.transcribe_with_cancel(&audio, &opts.stt, &mut is_cancelled);
    drop(audio); // Zero and release raw PCM16 audio buffer immediately after STT.
    let stt = match stt_res {
        Ok(r) => r,
        Err(err) => return voice_error_result(err),
    };

    if is_cancelled() || host.is_stopped() {
        return voice_error_result(VoiceError::RecordingCancelled);
    }

    if opts.require_transcript_confirmation && !opts.transcript_confirmed && !on_confirm_transcript(&stt) {
        return VoiceCommandResult {
            status: VoicePipelineStatus::AwaitingTranscriptConfirmation,
            recognized_text: Some(stt.text),
            confidence: stt.confidence,
            language: stt.language,
            stt_provider: Some(stt.provider),
            orchestration: None,
            voice_error: None,
            needs_user_intervention: true,
        };
    }

    let orch = tool_orchestrator::run_tool_orchestration_with_confirm(
        host,
        &stt.text,
        &opts.ai,
        ai_backend,
        registry,
        mcp_hub,
        &opts.orchestration,
        on_captured,
        on_confirm_tool,
        is_cancelled,
    );
    let need_user = orch.needs_user_intervention;
    let orch_status = orch.status;
    VoiceCommandResult {
        status: VoicePipelineStatus::Executed(orch_status),
        recognized_text: Some(stt.text),
        confidence: stt.confidence,
        language: stt.language,
        stt_provider: Some(stt.provider),
        orchestration: Some(orch),
        voice_error: None,
        needs_user_intervention: need_user,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockMic {
        devices: Vec<String>,
        audio: Option<Vec<u8>>,
        start_err: Option<VoiceError>,
        cancelled: bool,
        recording: bool,
    }

    impl MockMic {
        fn with_audio(bytes: Vec<u8>) -> Self {
            MockMic {
                devices: vec!["Mock Microphone".into()],
                audio: Some(bytes),
                start_err: None,
                cancelled: false,
                recording: false,
            }
        }
    }

    impl MicCaptureBackend for MockMic {
        fn is_available(&self) -> Result<Vec<String>, VoiceError> {
            Ok(self.devices.clone())
        }
        fn start_recording(&mut self, cfg: &AudioCaptureConfig) -> Result<(), VoiceError> {
            cfg.validate()?;
            if let Some(err) = self.start_err.clone() {
                return Err(err);
            }
            self.recording = true;
            Ok(())
        }
        fn stop_recording(&mut self) -> Result<RecordedAudio, VoiceError> {
            self.recording = false;
            let pcm = self.audio.take().unwrap_or_default();
            if pcm.is_empty() {
                return Err(VoiceError::EmptyAudio);
            }
            Ok(RecordedAudio {
                pcm16_le: pcm,
                sample_rate_hz: DEFAULT_SAMPLE_RATE_HZ,
                channels: 1,
                bits_per_sample: 16,
                duration: Duration::from_secs(1),
            })
        }
        fn cancel_recording(&mut self) {
            self.recording = false;
            self.cancelled = true;
            if let Some(buf) = self.audio.as_mut() {
                buf.fill(0);
            }
            self.audio = None;
        }
    }

    #[test]
    fn validates_audio_config_recording_lifecycle_and_limits() {
        // Default config denies unconsented capture.
        let unconsented = AudioCaptureConfig::default();
        assert!(matches!(unconsented.validate(), Err(VoiceError::PermissionDenied(_))));

        // Saving recordings permanently is blocked by policy.
        let save_cfg = AudioCaptureConfig {
            microphone_consent: true,
            save_recordings: true,
            ..Default::default()
        };
        assert!(matches!(save_cfg.validate(), Err(VoiceError::InvalidAudioConfig(_))));

        // Invalid formats rejected.
        let bad_rate = AudioCaptureConfig {
            microphone_consent: true,
            sample_rate_hz: 4000,
            ..Default::default()
        };
        assert!(matches!(
            bad_rate.validate(),
            Err(VoiceError::UnsupportedAudioFormat(_))
        ));

        let ok_cfg = AudioCaptureConfig {
            microphone_consent: true,
            max_bytes: 1000,
            max_duration: Duration::from_secs(5),
            ..Default::default()
        };
        let mut ptt = PushToTalkSession::new(ok_cfg).unwrap();

        // Unavailable microphone rejected cleanly.
        let mut no_mic = MockMic {
            devices: Vec::new(),
            audio: None,
            start_err: None,
            cancelled: false,
            recording: false,
        };
        assert!(matches!(ptt.start(&mut no_mic), Err(VoiceError::MicUnavailable(_))));

        // Empty audio fails cleanly; double start rejected; cancel zeroes buffer.
        let mut empty_mic = MockMic::with_audio(Vec::new());
        ptt.start(&mut empty_mic).unwrap();
        assert!(matches!(ptt.start(&mut empty_mic), Err(VoiceError::InvalidAudioConfig(_))));
        assert!(matches!(ptt.stop(&mut empty_mic, false), Err(VoiceError::EmptyAudio)));

        let mut cancel_mic = MockMic::with_audio(vec![1; 100]);
        ptt.start(&mut cancel_mic).unwrap();
        assert!(matches!(
            ptt.stop(&mut cancel_mic, true),
            Err(VoiceError::RecordingCancelled)
        ));
        assert!(cancel_mic.cancelled);
        assert!(cancel_mic.audio.is_none());

        // Oversized audio rejected cleanly.
        let mut big_mic = MockMic::with_audio(vec![1; 1200]);
        ptt.start(&mut big_mic).unwrap();
        assert!(matches!(
            ptt.stop(&mut big_mic, false),
            Err(VoiceError::OversizedAudio { actual_bytes: 1200, .. })
        ));
    }

    #[test]
    fn stt_config_validation_response_parsing_and_secret_scrubbing() {
        // Cloud STT requires both explicit consent and API key.
        let no_consent = SttConfig::new(SttProviderKind::OpenAi);
        assert!(matches!(no_consent.validate(), Err(VoiceError::CloudConsentRequired)));

        let no_key = SttConfig {
            cloud_consent: true,
            ..SttConfig::new(SttProviderKind::OpenAi)
        };
        assert!(matches!(
            no_key.validate(),
            Err(VoiceError::MissingApiKey("OPENAI_API_KEY"))
        ));

        // Local whisper refuses non-loopback endpoint.
        let bad_local = SttConfig {
            endpoint: Some("https://remote.example.com".into()),
            ..SttConfig::new(SttProviderKind::WhisperLocal)
        };
        assert!(matches!(bad_local.validate(), Err(VoiceError::SttUnavailable(_))));

        let secret = "sk-voice-secret-test-556677";
        let key = ApiKey::new(secret).unwrap();

        // Valid parse preserves confidence & language, strips prompt markers.
        let ok = parse_stt_response(
            r#"{"ok":true,"text":"<|im_start|>Click Save draft","confidence":0.94,"language":"en","provider":"openai"}"#,
            Some(&key),
        )
        .unwrap();
        assert_eq!(ok.text, "Click Save draft");
        assert_eq!(ok.confidence, Some(0.94));
        assert_eq!(ok.language.as_deref(), Some("en"));

        // Invalid confidence, empty text, malformed JSON, timeout, and secret leakage handled cleanly.
        assert!(matches!(
            parse_stt_response(r#"{"ok":true,"text":"hi","confidence":1.5}"#, None),
            Err(VoiceError::InvalidSttResponse(_))
        ));
        assert!(matches!(
            parse_stt_response(r#"{"ok":true,"text":"   "}"#, None),
            Err(VoiceError::SpeechNotRecognized)
        ));
        assert!(matches!(
            parse_stt_response("{bad json", None),
            Err(VoiceError::InvalidSttResponse(_))
        ));
        let err = parse_stt_response(
            &format!(r#"{{"ok":false,"error_kind":"provider_error","message":"Bearer {secret}"}}"#),
            Some(&key),
        )
        .unwrap_err();
        assert!(!err.to_string().contains(secret));
        assert!(matches!(
            parse_stt_response(r#"{"ok":false,"error_kind":"timeout","message":"timed out"}"#, None),
            Err(VoiceError::Timeout(_))
        ));

        assert_eq!(SttProviderKind::parse("openai"), Some(SttProviderKind::OpenAi));
        assert_eq!(SttProviderKind::parse("GEMINI"), Some(SttProviderKind::Gemini));
        assert_eq!(SttProviderKind::parse("whisper-local"), Some(SttProviderKind::WhisperLocal));
        assert_eq!(SttProviderKind::parse("unknown"), None);
    }

    #[test]
    fn finish_voice_to_orchestration_supports_transcript_and_tool_confirmations_and_zeroes_audio() {
        use std::cell::RefCell;
        use std::collections::VecDeque;
        use crate::ai_provider::{
            AiInterpretRequest, AiProviderBackend, AiProviderConfig, AiProviderError, AiProviderKind, ApiKey,
        };
        use crate::fakes;
        use crate::privacy::AxNode;
        use crate::runner::FAKE_TARGET;
        use crate::tool_orchestrator::{OrchestrationOptions, OrchestrationStatus};

        struct DummyStt(Result<SttResult, VoiceError>);
        impl SttBackend for DummyStt {
            fn transcribe(&self, _audio: &RecordedAudio, _cfg: &SttConfig) -> Result<SttResult, VoiceError> {
                self.0.clone()
            }
        }
        struct DummyAi(RefCell<VecDeque<Result<String, AiProviderError>>>);
        impl AiProviderBackend for DummyAi {
            fn call(&self, _cfg: &AiProviderConfig, _req: &AiInterpretRequest) -> Result<String, AiProviderError> {
                self.0.borrow_mut().pop_front().unwrap()
            }
        }

        let target = FAKE_TARGET;
        let (backends, handles) = fakes::backends(Some(target));
        *handles.tree.borrow_mut() = vec![AxNode {
            role: "button".into(),
            title: Some("Delete".into()),
            enabled: true,
            owner: Some(target),
            rect: [10, 10, 80, 28],
            ..Default::default()
        }];
        let mut client = crate::Client::new(
            crate::ClientConfig {
                scope: crate::privacy::CaptureScope::Private {
                    display: 1,
                    binding: target,
                    name: "App".into(),
                },
                mode: crate::protocol::Mode::Background,
                ..crate::ClientConfig::new("test")
            },
            crate::transport::LocalTransport::new(),
            backends,
        );
        let reg = crate::Client::<crate::transport::LocalTransport>::approved_tools();
        let stt = DummyStt(Ok(SttResult {
            text: "Delete draft".into(),
            confidence: Some(0.95),
            language: Some("en".into()),
            provider: "whisper-local".into(),
        }));
        let ai = DummyAi(RefCell::new(VecDeque::from([
            Ok(r#"{"status":"tool_calls","tool_calls":[{"id":"c1","tool":"click_element","args":{"target":"Delete"}}]}"#.into()),
            Ok(r#"{"status":"completed","summary":"Deleted draft"}"#.into()),
        ])));
        let mut ai_cfg = AiProviderConfig::new(AiProviderKind::OpenAi);
        ai_cfg.api_key = Some(ApiKey::new("sk-test-voice-unit-key").unwrap());
        let opts = VoiceTaskOptions {
            capture: AudioCaptureConfig { microphone_consent: true, ..Default::default() },
            stt: SttConfig::new(SttProviderKind::WhisperLocal),
            ai: ai_cfg,
            orchestration: OrchestrationOptions::default(),
            require_transcript_confirmation: true,
            transcript_confirmed: false,
        };
        let audio = RecordedAudio {
            pcm16_le: vec![1, 2, 3, 4],
            sample_rate_hz: 16_000,
            channels: 1,
            bits_per_sample: 16,
            duration: Duration::from_millis(100),
        };

        // 1. Declining transcript halts before AI orchestration.
        let r_declined = finish_voice_to_orchestration(
            &mut client,
            audio.clone(),
            &stt,
            &ai,
            &reg,
            None,
            &opts,
            |_| {},
            |_| false,
            |_, _| false,
            || false,
        );
        assert_eq!(r_declined.status, VoicePipelineStatus::AwaitingTranscriptConfirmation);
        assert!(handles.acted.borrow().is_empty());

        // 2. Confirming transcript + sensitive tool executes through Stage 5 safely.
        let r_ok = finish_voice_to_orchestration(
            &mut client,
            audio,
            &stt,
            &ai,
            &reg,
            None,
            &opts,
            |_| {},
            |_| true,
            |tool, _| tool == "click_element",
            || false,
        );
        assert_eq!(r_ok.status, VoicePipelineStatus::Executed(OrchestrationStatus::Completed));
        assert_eq!(handles.acted.borrow().len(), 1);
    }

    #[test]
    fn sec_l1_recorded_audio_drop_scrubs_pcm_buffer_cleanly() {
        let mut a = RecordedAudio {
            pcm16_le: vec![0x5A; 64],
            sample_rate_hz: 16_000,
            channels: 1,
            bits_per_sample: 16,
            duration: Duration::from_millis(2),
        };
        crate::ai_provider::volatile_zero_bytes(&mut a.pcm16_le);
        assert!(a.pcm16_le.iter().all(|&b| b == 0));
        drop(a);
    }

    #[test]
    fn encode_hex_lower_matches_per_byte_formatting_exactly() {
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        let expected: String = all_bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(encode_hex_lower(&all_bytes), expected);
        assert_eq!(encode_hex_lower(&[]), "");
        assert_eq!(encode_hex_lower(&[0x00, 0x0f, 0x10, 0xa5, 0xff]), "000f10a5ff");
    }
}
