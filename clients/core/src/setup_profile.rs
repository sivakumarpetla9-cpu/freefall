//! Stage 7.4 Setup Profile & Credential Store Abstraction.
//!
//! Stores strictly **non-secret** Windows desktop agent defaults cleanly in
//! JSON (`~/.freefall/windows-setup.json`) while keeping API keys out of disk
//! config files (`#[serde(deny_unknown_fields)]` rejects tampered secret keys).

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ai_provider::{AiProviderConfig, AiProviderKind, ApiKey, validate_endpoint};
use crate::protocol::Mode;
use crate::tts::{DEFAULT_SPEECH_RATE, DEFAULT_TTS_VOLUME, TtsConfig, TtsProviderKind};
use crate::voice::{SttConfig, SttProviderKind};

pub const SETUP_PROFILE_VERSION: u32 = 1;
pub const MAX_SETUP_PROFILE_BYTES: usize = 32 * 1024;
pub const SETUP_PROFILE_FILENAME: &str = "windows-setup.json";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupProfile {
    pub version: u32,
    pub default_mode: String,
    pub offline_planner: bool,
    pub ai_provider: String,
    #[serde(default)]
    pub ai_model: Option<String>,
    #[serde(default)]
    pub ai_endpoint: Option<String>,
    #[serde(default)]
    pub python_path: Option<String>,
    pub mic_consent: bool,
    pub cloud_stt_consent: bool,
    pub stt_provider: String,
    #[serde(default)]
    pub stt_model: Option<String>,
    #[serde(default)]
    pub stt_endpoint: Option<String>,
    #[serde(default)]
    pub stt_language: Option<String>,
    pub confirm_transcript: bool,
    pub tts_enabled: bool,
    #[serde(default)]
    pub tts_voice: Option<String>,
    pub tts_rate: f32,
    pub tts_volume: u8,
    #[serde(default)]
    pub mcp_config_path: Option<String>,
    pub use_saved_credentials: bool,
}

impl Default for SetupProfile {
    fn default() -> Self {
        SetupProfile {
            version: SETUP_PROFILE_VERSION,
            default_mode: "dry-run".into(),
            offline_planner: false,
            ai_provider: AiProviderKind::OpenAi.as_str().into(),
            ai_model: None,
            ai_endpoint: None,
            python_path: None,
            mic_consent: false,
            cloud_stt_consent: false,
            stt_provider: SttProviderKind::WhisperLocal.as_str().into(),
            stt_model: None,
            stt_endpoint: None,
            stt_language: None,
            confirm_transcript: true,
            tts_enabled: false,
            tts_voice: None,
            tts_rate: DEFAULT_SPEECH_RATE,
            tts_volume: DEFAULT_TTS_VOLUME,
            mcp_config_path: None,
            use_saved_credentials: false,
        }
    }
}

impl SetupProfile {
    /// Parse a validated [`Mode`] (refuses `drive` mode in saved profiles).
    pub fn parsed_mode(&self) -> Result<Mode, String> {
        let mode = Mode::parse(&self.default_mode)
            .ok_or_else(|| format!("unsupported default_mode {:?}", self.default_mode))?;
        if mode == Mode::Drive {
            return Err("drive mode cannot be persisted as default_mode".into());
        }
        Ok(mode)
    }

    pub fn parsed_ai_provider(&self) -> Result<AiProviderKind, String> {
        AiProviderKind::parse(&self.ai_provider)
            .ok_or_else(|| format!("unsupported ai_provider {:?}", self.ai_provider))
    }

    pub fn parsed_stt_provider(&self) -> Result<SttProviderKind, String> {
        SttProviderKind::parse(&self.stt_provider)
            .filter(|p| *p != SttProviderKind::Fake)
            .ok_or_else(|| format!("unsupported stt_provider {:?}", self.stt_provider))
    }

    /// Validate all fields fail-closed before saving or applying defaults.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != SETUP_PROFILE_VERSION {
            return Err(format!(
                "unsupported setup profile version {}; expected {SETUP_PROFILE_VERSION}",
                self.version
            ));
        }
        let _ = self.parsed_mode()?;
        let ai_kind = self.parsed_ai_provider()?;
        let mut ai_cfg = AiProviderConfig::new(ai_kind);
        if let Some(m) = &self.ai_model {
            if m.trim().is_empty() || m.chars().any(char::is_control) {
                return Err("ai_model cannot be empty or contain control characters".into());
            }
            ai_cfg.model = m.trim().to_string();
        }
        if let Some(ep) = &self.ai_endpoint {
            validate_endpoint(ep).map_err(|e| e.to_string())?;
            ai_cfg.endpoint = Some(ep.clone());
        }
        if let Some(py) = &self.python_path
            && (py.trim().is_empty() || py.chars().any(char::is_control))
        {
            return Err("python_path contains invalid characters".into());
        }
        let stt_kind = self.parsed_stt_provider()?;
        let mut stt_cfg = SttConfig::new(stt_kind);
        if let Some(m) = &self.stt_model {
            if m.trim().is_empty() || m.chars().any(char::is_control) {
                return Err("stt_model cannot be empty or contain control characters".into());
            }
            stt_cfg.model = m.trim().to_string();
        }
        stt_cfg.endpoint = self.stt_endpoint.clone();
        stt_cfg.language = self.stt_language.clone();
        stt_cfg.cloud_consent = true;
        stt_cfg.api_key = stt_kind
            .primary_env_var()
            .and_then(|_| ApiKey::new("sk-setup-profile-probe-key").ok());
        stt_cfg.validate().map_err(|e| e.to_string())?;

        let mut tts_cfg = TtsConfig {
            enabled: self.tts_enabled,
            provider: TtsProviderKind::WindowsNative,
            voice: self.tts_voice.clone(),
            rate: self.tts_rate,
            volume: self.tts_volume,
            ..Default::default()
        };
        if !tts_cfg.enabled {
            tts_cfg.enabled = true;
            tts_cfg.validate().map_err(|e| e.to_string())?;
        } else {
            tts_cfg.validate().map_err(|e| e.to_string())?;
        }
        if let Some(mcp) = &self.mcp_config_path
            && (mcp.trim().is_empty() || mcp.chars().any(char::is_control))
        {
            return Err("mcp_config_path contains invalid characters".into());
        }
        Ok(())
    }

    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("cannot access setup profile {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("setup profile {} must be a regular non-symlink file", path.display()));
        }
        if meta.len() > MAX_SETUP_PROFILE_BYTES as u64 {
            return Err(format!(
                "setup profile {} exceeds {MAX_SETUP_PROFILE_BYTES} bytes",
                path.display()
            ));
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read setup profile {}: {e}", path.display()))?;
        let cleaned = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
        let parsed: SetupProfile = serde_json::from_str(cleaned)
            .map_err(|e| format!("invalid setup profile JSON in {}: {e}", path.display()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create config directory {}: {e}", parent.display()))?;
        }
        if let Ok(meta) = fs::symlink_metadata(path)
            && (meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err(format!("refusing to overwrite non-regular setup path {}", path.display()));
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed to serialize setup profile: {e}"))?;
        if json.len() > MAX_SETUP_PROFILE_BYTES {
            return Err("serialized setup profile exceeds size limit".into());
        }
        let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
        fs::write(&tmp, json.as_bytes())
            .map_err(|e| format!("failed to write temporary setup file {}: {e}", tmp.display()))?;
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("failed to commit setup profile {}: {e}", path.display()));
        }
        Ok(())
    }
}

pub fn default_setup_profile_path() -> Result<PathBuf, String> {
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    #[cfg(not(windows))]
    let home = std::env::var_os("HOME");
    let root = home
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "cannot locate user home directory for .freefall profile".to_string())?;
    Ok(root.join(".freefall").join(SETUP_PROFILE_FILENAME))
}

/// Optional platform credential store (e.g. Windows Credential Manager) keeping
/// API keys out of plaintext JSON configs, CLI arguments, and logs.
pub trait CredentialStore {
    fn backend_name(&self) -> &'static str;
    fn load_secret(&self, provider: AiProviderKind) -> Result<Option<ApiKey>, String>;
    fn save_secret(&mut self, provider: AiProviderKind, key: &ApiKey) -> Result<(), String>;
    fn delete_secret(&mut self, provider: AiProviderKind) -> Result<(), String>;
}

/// Env-only no-op store used when credential persistence is disabled or unavailable.
#[derive(Default)]
pub struct EnvOnlyCredentialStore;
impl CredentialStore for EnvOnlyCredentialStore {
    fn backend_name(&self) -> &'static str {
        "environment-only"
    }
    fn load_secret(&self, _provider: AiProviderKind) -> Result<Option<ApiKey>, String> {
        Ok(None)
    }
    fn save_secret(&mut self, _provider: AiProviderKind, _key: &ApiKey) -> Result<(), String> {
        Err("persistent credential store disabled; set API keys via environment variables".into())
    }
    fn delete_secret(&mut self, _provider: AiProviderKind) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ApiKeySource {
    Environment,
    CredentialStore,
    SessionPrompt,
    Missing,
}

impl fmt::Display for ApiKeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiKeySource::Environment => f.write_str("environment"),
            ApiKeySource::CredentialStore => f.write_str("credential-store"),
            ApiKeySource::SessionPrompt => f.write_str("session-input"),
            ApiKeySource::Missing => f.write_str("missing"),
        }
    }
}

/// Resolve an API key strictly from environment first, then optionally from [`CredentialStore`].
pub fn resolve_api_key_with_store(
    provider: AiProviderKind,
    store: &dyn CredentialStore,
    allow_saved_store: bool,
) -> (Option<ApiKey>, ApiKeySource) {
    if let Some(k) = ApiKey::from_env(provider) {
        return (Some(k), ApiKeySource::Environment);
    }
    if allow_saved_store
        && let Ok(Some(k)) = store.load_secret(provider)
    {
        return (Some(k), ApiKeySource::CredentialStore);
    }
    (None, ApiKeySource::Missing)
}

/// Never reveal prefix, suffix, or secret characters in UI diagnostics.
pub fn redact_key_status(key: Option<&ApiKey>, source: ApiKeySource) -> String {
    match key {
        Some(k) => format!("[SET ({source}), len={}, redacted]", k.as_str().len()),
        None => "[NOT SET]".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_profile_validates_rejects_secrets_and_drive_and_persists_cleanly() {
        let p = SetupProfile {
            ai_model: Some("gpt-4o-mini".into()),
            default_mode: "background".into(),
            mic_consent: true,
            use_saved_credentials: true,
            ..Default::default()
        };
        p.validate().unwrap();

        // Drive mode refused cleanly.
        let mut drive = p.clone();
        drive.default_mode = "drive".into();
        assert!(drive.validate().is_err());

        // Remote unencrypted AI endpoint refused.
        let mut bad_ep = p.clone();
        bad_ep.ai_endpoint = Some("http://evil.invalid/v1".into());
        assert!(bad_ep.validate().is_err());

        // Tampered JSON containing secret field or unknown field rejected fail-closed (`deny_unknown_fields`).
        let dir = std::env::temp_dir().join(format!("freefall_setup_profile_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("windows-setup.json");

        p.save_to_path(&file).unwrap();
        let raw = fs::read_to_string(&file).unwrap();
        assert!(!raw.contains("api_key") && !raw.contains("sk-"));
        let loaded = SetupProfile::load_from_path(&file).unwrap();
        assert_eq!(loaded, p);

        fs::write(&file, r#"{"version":1,"api_key":"sk-leak"}"#).unwrap();
        assert!(SetupProfile::load_from_path(&file).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
