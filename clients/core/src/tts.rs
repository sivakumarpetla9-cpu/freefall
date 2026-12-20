//! Stage 6.6 Text-to-Speech (Fast MVP).
//!
//! Provides a modular, provider-independent TTS abstraction (`TtsBackend`,
//! `TtsProviderKind`, `TtsConfig`, `TtsRequest`, `TtsResult`, `TtsError`),
//! strict secret/sensitive-data sanitization, length/rate/volume bounds,
//! cancellation, and safe text-only fallback integration with Stage 6.3/6.5.
//! Spoken output never confirms or triggers desktop actions.

use std::fmt;
use std::time::{Duration, Instant};

use crate::ai_provider::{ApiKey, sanitize_ai_screen_summary, scrub_credentials, validate_endpoint};
use crate::tool_orchestrator::{OrchestrationResult, OrchestrationStatus};

pub const MAX_TTS_TEXT_CHARS: usize = 1_000;
pub const MIN_SPEECH_RATE: f32 = 0.5;
pub const MAX_SPEECH_RATE: f32 = 2.0;
pub const DEFAULT_SPEECH_RATE: f32 = 1.0;
pub const DEFAULT_TTS_VOLUME: u8 = 100;
pub const DEFAULT_TTS_TIMEOUT: Duration = Duration::from_secs(15);
pub const MAX_TTS_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtsProviderKind {
    WindowsNative,
    CloudOpenAi,
    CloudGemini,
    LocalCustom,
    Fake,
}

impl TtsProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TtsProviderKind::WindowsNative => "windows-sapi",
            TtsProviderKind::CloudOpenAi => "openai-tts",
            TtsProviderKind::CloudGemini => "gemini-tts",
            TtsProviderKind::LocalCustom => "local-tts",
            TtsProviderKind::Fake => "fake-tts",
        }
    }

    pub fn requires_cloud_consent(self) -> bool {
        matches!(self, TtsProviderKind::CloudOpenAi | TtsProviderKind::CloudGemini)
    }

    pub fn primary_env_var(self) -> Option<&'static str> {
        match self {
            TtsProviderKind::CloudOpenAi => Some("OPENAI_API_KEY"),
            TtsProviderKind::CloudGemini => Some("GEMINI_API_KEY"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TtsError {
    Disabled,
    EmptyText,
    OversizedText { actual_chars: usize, max_chars: usize },
    InvalidConfig(String),
    VoiceUnavailable(String),
    AudioDeviceUnavailable(String),
    ProviderUnavailable(String),
    CloudConsentRequired,
    MissingApiKey(&'static str),
    Cancelled,
    Timeout(String),
    PlaybackFailed(String),
}

impl fmt::Display for TtsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TtsError::Disabled => write!(f, "text-to-speech is disabled"),
            TtsError::EmptyText => write!(f, "speech text cannot be empty"),
            TtsError::OversizedText {
                actual_chars,
                max_chars,
            } => write!(f, "speech text length ({actual_chars}) exceeds limit ({max_chars})"),
            TtsError::InvalidConfig(why) => write!(f, "invalid TTS config: {why}"),
            TtsError::VoiceUnavailable(why) => write!(f, "voice unavailable: {why}"),
            TtsError::AudioDeviceUnavailable(why) => write!(f, "audio output device unavailable: {why}"),
            TtsError::ProviderUnavailable(why) => write!(f, "TTS provider unavailable: {why}"),
            TtsError::CloudConsentRequired => {
                write!(f, "explicit cloud TTS consent is required before sending text to cloud audio")
            }
            TtsError::MissingApiKey(var) => write!(f, "missing TTS API key (set {var})"),
            TtsError::Cancelled => write!(f, "speech playback cancelled"),
            TtsError::Timeout(why) => write!(f, "speech synthesis timed out: {why}"),
            TtsError::PlaybackFailed(why) => write!(f, "speech playback failed: {why}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TtsConfig {
    pub enabled: bool,
    pub provider: TtsProviderKind,
    pub voice: Option<String>,
    pub language: Option<String>,
    /// Playback speed multiplier (`0.5..=2.0`, default `1.0`).
    pub rate: f32,
    /// Volume percentage (`0..=100`, default `100`).
    pub volume: u8,
    pub endpoint: Option<String>,
    pub api_key: Option<ApiKey>,
    /// Cloud TTS requires explicit user opt-in.
    pub cloud_consent: bool,
    /// Disabled by default: generated speech audio is never persisted permanently.
    pub save_audio: bool,
    pub timeout: Duration,
}

impl Default for TtsConfig {
    fn default() -> Self {
        Self::new(TtsProviderKind::WindowsNative)
    }
}

impl TtsConfig {
    pub fn new(provider: TtsProviderKind) -> Self {
        TtsConfig {
            enabled: true,
            provider,
            voice: None,
            language: None,
            rate: DEFAULT_SPEECH_RATE,
            volume: DEFAULT_TTS_VOLUME,
            endpoint: None,
            api_key: None,
            cloud_consent: false,
            save_audio: false,
            timeout: DEFAULT_TTS_TIMEOUT,
        }
    }

    pub fn disabled() -> Self {
        TtsConfig {
            enabled: false,
            ..Self::default()
        }
    }

    pub fn validate(&self) -> Result<(), TtsError> {
        if self.save_audio {
            return Err(TtsError::InvalidConfig(
                "saving synthesized speech audio permanently is disabled by policy".into(),
            ));
        }
        if !self.rate.is_finite() || !(MIN_SPEECH_RATE..=MAX_SPEECH_RATE).contains(&self.rate) {
            return Err(TtsError::InvalidConfig(format!(
                "speech rate must be between {MIN_SPEECH_RATE} and {MAX_SPEECH_RATE}"
            )));
        }
        if self.volume > 100 {
            return Err(TtsError::InvalidConfig("speech volume must be 0..=100".into()));
        }
        if self.timeout.is_zero() || self.timeout > MAX_TTS_TIMEOUT {
            return Err(TtsError::InvalidConfig(
                "TTS timeout must be between 1ms and 60s".into(),
            ));
        }
        if let Some(voice) = &self.voice {
            let v = voice.trim();
            if v.is_empty() || v.len() > 120 || v.chars().any(char::is_control) {
                return Err(TtsError::InvalidConfig("invalid voice selector".into()));
            }
        }
        if let Some(lang) = &self.language {
            let l = lang.trim();
            if !l.is_empty() && (l.len() > 16 || !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')) {
                return Err(TtsError::InvalidConfig(format!("invalid language tag {l:?}")));
            }
        }
        if let Some(ep) = &self.endpoint
            && !ep.trim().is_empty()
        {
            validate_endpoint(ep).map_err(|e| TtsError::ProviderUnavailable(e.to_string()))?;
        }
        if self.provider.requires_cloud_consent() {
            if !self.cloud_consent {
                return Err(TtsError::CloudConsentRequired);
            }
            if self.api_key.is_none()
                && let Some(var) = self.provider.primary_env_var()
            {
                return Err(TtsError::MissingApiKey(var));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TtsRequest {
    pub text: String,
    pub voice_override: Option<String>,
    pub rate_override: Option<f32>,
    pub volume_override: Option<u8>,
    pub wait_for_completion: bool,
}

impl TtsRequest {
    pub fn new(text: impl Into<String>) -> Self {
        TtsRequest {
            text: text.into(),
            voice_override: None,
            rate_override: None,
            volume_override: None,
            wait_for_completion: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtsVoiceInfo {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtsResult {
    pub spoken: bool,
    pub spoken_text: String,
    pub provider: String,
    pub voice_used: Option<String>,
    pub duration_ms: u64,
    pub fallback_reason: Option<String>,
}

pub trait TtsBackend {
    fn list_voices(&self) -> Result<Vec<TtsVoiceInfo>, TtsError>;
    fn speak(
        &mut self,
        req: &TtsRequest,
        cfg: &TtsConfig,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<TtsResult, TtsError>;
    fn stop(&mut self) -> Result<(), TtsError>;
}

/// Scrub credentials, sensitive label values, control chars, prompt markers,
/// and XML/SSML tags before any text may reach speech synthesis.
pub fn sanitize_speech_text(raw: &str, secrets: &[&ApiKey]) -> String {
    let mut text = raw.to_string();
    for key in secrets {
        text = scrub_credentials(&text, Some(key));
    }
    text = scrub_credentials(&text, None);
    text = sanitize_ai_screen_summary(&text);

    // Strip sensitive key=value / key:value fragments (password, passcode, secret, token, pin, cvv, ssn, auth headers).
    for kw in [
        "authorization:",
        "x-api-key:",
        "x-goog-api-key:",
        "cookie:",
        "session_token=",
        "session_token:",
        "access_token=",
        "access_token:",
        "refresh_token=",
        "refresh_token:",
        "otp:",
        "otp=",
        "password:",
        "password=",
        "passcode:",
        "passcode=",
        "secret:",
        "secret=",
        "api_key:",
        "api_key=",
        "token:",
        "token=",
        "pin:",
        "pin=",
        "cvv:",
        "cvv=",
        "ssn:",
        "ssn=",
    ] {
        loop {
            let low = text.to_ascii_lowercase();
            let Some(idx) = low.find(kw) else { break };
            let val_start = idx + kw.len();
            let after = text[val_start..].trim_start();
            let ws_skip = text[val_start..].len() - after.len();
            let val_end = after
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\''))
                .map_or(text.len(), |off| val_start + ws_skip + off);
            text.replace_range(idx..val_end, "[redacted]");
        }
    }

    // Remove angle brackets so SAPI / XML synthesis cannot interpret tags/SSML.
    text.replace(['<', '>'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Validate, sanitize, and bound speech text against `MAX_TTS_TEXT_CHARS`.
pub fn prepare_speech_text(raw: &str, secrets: &[&ApiKey]) -> Result<String, TtsError> {
    let cleaned = sanitize_speech_text(raw, secrets);
    let len = cleaned.chars().count();
    if len == 0 {
        return Err(TtsError::EmptyText);
    }
    if len > MAX_TTS_TEXT_CHARS {
        return Err(TtsError::OversizedText {
            actual_chars: len,
            max_chars: MAX_TTS_TEXT_CHARS,
        });
    }
    Ok(cleaned)
}

/// Strictly validate TTS request & config, returning sanitized plain speech text.
pub fn validate_tts_call(req: &TtsRequest, cfg: &TtsConfig, secrets: &[&ApiKey]) -> Result<String, TtsError> {
    if !cfg.enabled {
        return Err(TtsError::Disabled);
    }
    cfg.validate()?;
    if let Some(rate) = req.rate_override
        && (!rate.is_finite() || !(MIN_SPEECH_RATE..=MAX_SPEECH_RATE).contains(&rate))
    {
        return Err(TtsError::InvalidConfig(format!(
            "rate_override must be {MIN_SPEECH_RATE}..={MAX_SPEECH_RATE}"
        )));
    }
    if let Some(vol) = req.volume_override
        && vol > 100
    {
        return Err(TtsError::InvalidConfig("volume_override must be 0..=100".into()));
    }
    if let Some(v) = &req.voice_override
        && (v.trim().is_empty() || v.len() > 120 || v.chars().any(char::is_control))
    {
        return Err(TtsError::InvalidConfig("invalid voice_override".into()));
    }
    prepare_speech_text(&req.text, secrets)
}

/// Summarize an [`OrchestrationResult`] into concise, safe spoken feedback.
/// Never speaks raw unverified MCP payloads or internal debug details.
pub fn format_orchestration_speech_summary(res: &OrchestrationResult, secrets: &[&ApiKey]) -> String {
    let raw = match res.status {
        OrchestrationStatus::Completed => res
            .final_summary
            .clone()
            .unwrap_or_else(|| "Task completed.".into()),
        OrchestrationStatus::NeedsClarification => res
            .clarification_prompt
            .clone()
            .unwrap_or_else(|| "Clarification is needed before continuing.".into()),
        OrchestrationStatus::ConfirmationRequired => res
            .stop_reason
            .clone()
            .unwrap_or_else(|| "Explicit confirmation is required before acting.".into()),
        OrchestrationStatus::Rejected => format!(
            "Request refused: {}",
            res.stop_reason.as_deref().unwrap_or("safety check")
        ),
        OrchestrationStatus::DuplicateMutationPrevented => {
            "Stopped duplicate mutating action safely.".into()
        }
        OrchestrationStatus::LimitExceeded => "Execution limit reached; stopping.".into(),
        OrchestrationStatus::Cancelled => "Action cancelled.".into(),
        OrchestrationStatus::TimedOut => "Operation timed out.".into(),
        OrchestrationStatus::TargetLost => "Target window is no longer available.".into(),
        OrchestrationStatus::Failed => format!(
            "Task failed: {}",
            res.stop_reason.as_deref().unwrap_or("unknown error")
        ),
    };
    let clean = sanitize_speech_text(&raw, secrets);
    clean.chars().take(MAX_TTS_TEXT_CHARS).collect()
}

/// Speak sanitized text using `tts`, cleanly falling back to text-only output
/// if TTS is disabled, unconfigured, or hardware/provider synthesis fails.
pub fn speak_with_fallback(
    tts: &mut dyn TtsBackend,
    raw_text: &str,
    cfg: &TtsConfig,
    secrets: &[&ApiKey],
    is_cancelled: &mut dyn FnMut() -> bool,
) -> TtsResult {
    speak_with_fallback_with_wait(tts, raw_text, cfg, secrets, true, is_cancelled)
}

/// Variant of [`speak_with_fallback`] allowing non-blocking (`wait_for_completion = false`)
/// interactive playback while still enforcing cancellation and `stop()` cleanup.
pub fn speak_with_fallback_with_wait(
    tts: &mut dyn TtsBackend,
    raw_text: &str,
    cfg: &TtsConfig,
    secrets: &[&ApiKey],
    wait_for_completion: bool,
    is_cancelled: &mut dyn FnMut() -> bool,
) -> TtsResult {
    let sanitized = sanitize_speech_text(raw_text, secrets)
        .chars()
        .take(MAX_TTS_TEXT_CHARS)
        .collect::<String>();

    if !cfg.enabled {
        return TtsResult {
            spoken: false,
            spoken_text: sanitized,
            provider: cfg.provider.as_str().into(),
            voice_used: cfg.voice.clone(),
            duration_ms: 0,
            fallback_reason: Some("TTS disabled; returning text-only response".into()),
        };
    }
    if sanitized.is_empty() {
        return TtsResult {
            spoken: false,
            spoken_text: sanitized,
            provider: cfg.provider.as_str().into(),
            voice_used: cfg.voice.clone(),
            duration_ms: 0,
            fallback_reason: Some(TtsError::EmptyText.to_string()),
        };
    }
    if is_cancelled() {
        let _ = tts.stop();
        return TtsResult {
            spoken: false,
            spoken_text: sanitized,
            provider: cfg.provider.as_str().into(),
            voice_used: cfg.voice.clone(),
            duration_ms: 0,
            fallback_reason: Some(TtsError::Cancelled.to_string()),
        };
    }
    if let Err(err) = cfg.validate() {
        return TtsResult {
            spoken: false,
            spoken_text: sanitized,
            provider: cfg.provider.as_str().into(),
            voice_used: cfg.voice.clone(),
            duration_ms: 0,
            fallback_reason: Some(err.to_string()),
        };
    }

    let mut req = TtsRequest::new(sanitized.clone());
    req.wait_for_completion = wait_for_completion;
    let start = Instant::now();
    match tts.speak(&req, cfg, is_cancelled) {
        Ok(mut ok) => {
            if ok.duration_ms == 0 {
                ok.duration_ms = start.elapsed().as_millis() as u64;
            }
            ok
        }
        Err(err) => {
            let _ = tts.stop();
            TtsResult {
                spoken: false,
                spoken_text: sanitized,
                provider: cfg.provider.as_str().into(),
                voice_used: cfg.voice.clone(),
                duration_ms: start.elapsed().as_millis() as u64,
                fallback_reason: Some(err.to_string()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockTts {
        voices: Vec<TtsVoiceInfo>,
        spoken_log: Vec<String>,
        fail_with: Option<TtsError>,
        stopped: bool,
    }

    impl MockTts {
        fn new() -> Self {
            MockTts {
                voices: vec![TtsVoiceInfo {
                    id: "mock-en".into(),
                    name: "Mock English Voice".into(),
                }],
                spoken_log: Vec::new(),
                fail_with: None,
                stopped: false,
            }
        }
    }

    impl TtsBackend for MockTts {
        fn list_voices(&self) -> Result<Vec<TtsVoiceInfo>, TtsError> {
            Ok(self.voices.clone())
        }
        fn speak(
            &mut self,
            req: &TtsRequest,
            cfg: &TtsConfig,
            is_cancelled: &mut dyn FnMut() -> bool,
        ) -> Result<TtsResult, TtsError> {
            if is_cancelled() {
                self.stopped = true;
                return Err(TtsError::Cancelled);
            }
            if let Some(err) = self.fail_with.clone() {
                return Err(err);
            }
            let clean = validate_tts_call(req, cfg, &[])?;
            self.spoken_log.push(clean.clone());
            Ok(TtsResult {
                spoken: true,
                spoken_text: clean,
                provider: cfg.provider.as_str().into(),
                voice_used: req.voice_override.clone().or_else(|| cfg.voice.clone()),
                duration_ms: 12,
                fallback_reason: None,
            })
        }
        fn stop(&mut self) -> Result<(), TtsError> {
            self.stopped = true;
            Ok(())
        }
    }

    #[test]
    fn validates_tts_config_providers_bounds_and_sanitizes_secrets() {
        // Rate, volume, persistence, and cloud consent checks.
        let ok = TtsConfig::new(TtsProviderKind::Fake);
        assert!(ok.validate().is_ok());

        let bad_rate = TtsConfig {
            rate: 3.0,
            ..Default::default()
        };
        assert!(matches!(bad_rate.validate(), Err(TtsError::InvalidConfig(_))));

        let bad_vol = TtsConfig {
            volume: 101,
            ..Default::default()
        };
        assert!(matches!(bad_vol.validate(), Err(TtsError::InvalidConfig(_))));

        let save_audio = TtsConfig {
            save_audio: true,
            ..Default::default()
        };
        assert!(matches!(save_audio.validate(), Err(TtsError::InvalidConfig(_))));

        let no_consent = TtsConfig::new(TtsProviderKind::CloudOpenAi);
        assert!(matches!(no_consent.validate(), Err(TtsError::CloudConsentRequired)));

        let no_key = TtsConfig {
            cloud_consent: true,
            ..TtsConfig::new(TtsProviderKind::CloudGemini)
        };
        assert!(matches!(no_key.validate(), Err(TtsError::MissingApiKey("GEMINI_API_KEY"))));

        // Sanitization strips secrets, XML/SSML tags, password values, and prompt markers.
        let api_key = ApiKey::new("sk-tts-secret-990011").unwrap();
        let raw = "<speak><|im_start|>Result ok; password=mysecret123 sk-tts-secret-990011 token:tok123</speak>";
        let clean = prepare_speech_text(raw, &[&api_key]).unwrap();
        assert!(!clean.contains("sk-tts-secret-990011"));
        assert!(!clean.contains("mysecret123"));
        assert!(!clean.contains("tok123"));
        assert!(!clean.contains("<speak>"));
        assert!(!clean.contains("<|im_start|>"));
        assert!(clean.contains("Result ok"));

        // Empty & oversized text rejected strictly.
        assert!(matches!(prepare_speech_text("   ", &[]), Err(TtsError::EmptyText)));
        let huge = "a".repeat(MAX_TTS_TEXT_CHARS + 5);
        assert!(matches!(
            prepare_speech_text(&huge, &[]),
            Err(TtsError::OversizedText { .. })
        ));
    }

    #[test]
    fn handles_disabled_cancellation_and_provider_error_fallback() {
        let mut tts = MockTts::new();
        let disabled = TtsConfig::disabled();
        let dis_res = speak_with_fallback(&mut tts, "Done searching.", &disabled, &[], &mut || false);
        assert!(!dis_res.spoken);
        assert_eq!(dis_res.spoken_text, "Done searching.");
        assert!(dis_res.fallback_reason.is_some());
        assert!(tts.spoken_log.is_empty());

        // Provider failure degrades gracefully to text-only fallback and calls stop().
        tts.fail_with = Some(TtsError::PlaybackFailed("audio driver disconnected".into()));
        let fake_cfg = TtsConfig::new(TtsProviderKind::Fake);
        let fb = speak_with_fallback(&mut tts, "Search complete.", &fake_cfg, &[], &mut || false);
        assert!(!fb.spoken);
        assert_eq!(fb.spoken_text, "Search complete.");
        assert!(fb.fallback_reason.unwrap().contains("audio driver disconnected"));
        assert!(tts.stopped);

        // Cancellation stops playback cleanly.
        tts.fail_with = None;
        tts.stopped = false;
        let can = speak_with_fallback(&mut tts, "Speak", &fake_cfg, &[], &mut || true);
        assert!(!can.spoken);
        assert!(tts.stopped);
        assert!(can.fallback_reason.unwrap().contains("cancelled"));

        // PERF-01: non-blocking fallback mode dispatches without blocking while still cancelling via stop().
        tts.stopped = false;
        let async_ok = speak_with_fallback_with_wait(&mut tts, "Async hello.", &fake_cfg, &[], false, &mut || false);
        assert!(async_ok.spoken);
        assert_eq!(async_ok.spoken_text, "Async hello.");
        let async_cancel = speak_with_fallback_with_wait(&mut tts, "Cancel me", &fake_cfg, &[], false, &mut || true);
        assert!(!async_cancel.spoken);
        assert!(tts.stopped);
    }
}
