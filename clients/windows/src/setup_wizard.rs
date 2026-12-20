//! Stage 7.4 First-run Setup Wizard for Freefall Windows Desktop Agent.
//!
//! Covers environment validation, Python brain interpreter detection,
//! OpenAI / Gemini / offline-planner setup, per-user Windows Credential Manager
//! secret handling (never written to plaintext config files or CLI args),
//! explicit voice/STT/TTS consent, explicit MCP config probing, and clean
//! `--reset` removal.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use freefall_client_core::ai_provider::{
    AiInterpretRequest, AiProviderBackend, AiProviderConfig, AiProviderKind, ApiKey, PythonProviderBackend,
    scrub_credentials, validate_endpoint,
};
use freefall_client_core::mcp_client::{McpHub, McpServerConnection, load_mcp_config_from_path};
use freefall_client_core::setup_profile::{
    ApiKeySource, CredentialStore, EnvOnlyCredentialStore, SETUP_PROFILE_VERSION, SetupProfile,
    default_setup_profile_path, redact_key_status, resolve_api_key_with_store,
};
use freefall_client_core::transport::resolve_python_executable;
use freefall_client_core::tts::{TtsConfig, TtsProviderKind};
use freefall_client_core::voice::{SttConfig, SttProviderKind};

#[cfg(windows)]
use crate::win::cred::WinCredStore;
#[cfg(windows)]
use freefall_client_core::tts::TtsBackend;
#[cfg(windows)]
use freefall_client_core::voice::MicCaptureBackend;

pub const SETUP_USAGE: &str = "usage: freefall-windows setup [--non-interactive | --check] [--reset] \
[--config-path PATH] [--python PATH] [--fake]";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SetupArgs {
    pub non_interactive: bool,
    pub reset: bool,
    pub config_path: Option<PathBuf>,
    pub python: Option<String>,
    pub fake: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonEnvInfo {
    pub executable: String,
    pub version: String,
    pub freefall_ready: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpProbeReport {
    pub server_id: String,
    pub total_tools: usize,
    pub permitted_tools: usize,
    pub read_only_tools: usize,
}

pub trait SetupEnvOps {
    fn check_windows_host(&self) -> Result<String, String>;
    fn check_python(&self, explicit: Option<&str>) -> Result<PythonEnvInfo, String>;
    fn check_microphone(&self) -> Result<Vec<String>, String>;
    fn check_tts(&self) -> Result<Vec<String>, String>;
    fn test_ai_connection(&self, cfg: &AiProviderConfig) -> Result<String, String>;
    fn test_mcp_config(&self, path: &Path, creds: &[&ApiKey]) -> Result<Vec<McpProbeReport>, String>;
}

pub struct RealSetupEnv;

const DEFAULT_PYTHON_CHECK_TIMEOUT: Duration = Duration::from_secs(10);

fn run_command_with_timeout(
    exe: &Path,
    args: &[&str],
    timeout: Duration,
    is_cancelled: &mut dyn FnMut() -> bool,
) -> Result<(bool, String, String), String> {
    if is_cancelled() {
        return Err("python environment check cancelled".into());
    }
    let mut child = Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch python at {}: {e}", exe.display()))?;
    let start = Instant::now();
    loop {
        if is_cancelled() {
            let _ = child.kill();
            let _ = child.wait();
            return Err("python environment check cancelled".into());
        }
        match child.try_wait() {
            Ok(Some(_)) => {
                let out = child
                    .wait_with_output()
                    .map_err(|e| format!("failed to collect python probe output: {e}"))?;
                return Ok((
                    out.status.success(),
                    String::from_utf8_lossy(&out.stdout).trim().to_string(),
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                ));
            }
            Ok(None) if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "python environment check timed out after {:.1}s",
                    timeout.as_secs_f64()
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting on python probe: {e}"));
            }
        }
    }
}

const PYTHON_ENV_PROBE_SCRIPT: &str = "\
import sys
print(sys.version.split()[0])
try:
    import freefall, freefall.providers, freefall.providers.task_interpreter, freefall.audio.stt_bridge
    print('FREEFALL_READY')
except Exception as exc:
    msg = (type(exc).__name__ + ': ' + str(exc)).replace('\\r', ' ').replace('\\n', ' ')
    print('FREEFALL_ERR:' + msg)
";

fn parse_python_probe_output(exe: &Path, ok: bool, stdout: &str, stderr: &str) -> PythonEnvInfo {
    let mut lines = stdout.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next();
    let (version, first_is_marker) = match first {
        Some(v) if v == "FREEFALL_READY" || v.starts_with("FREEFALL_ERR:") => ("unknown".to_string(), true),
        Some(v) => (v.to_string(), false),
        None => ("unknown".to_string(), false),
    };
    let status_line = if first_is_marker {
        first
    } else {
        lines.find(|l| *l == "FREEFALL_READY" || l.starts_with("FREEFALL_ERR:"))
    };
    if ok && status_line == Some("FREEFALL_READY") {
        return PythonEnvInfo {
            executable: exe.to_string_lossy().into_owned(),
            version: if version == "unknown" { "3.x".into() } else { version },
            freefall_ready: true,
            detail: "freefall.providers.task_interpreter + freefall.audio.stt_bridge importable".into(),
        };
    }
    let detail = if let Some(err) = status_line.and_then(|l| l.strip_prefix("FREEFALL_ERR:")) {
        scrub_credentials(err.trim(), None)
    } else {
        scrub_credentials(stderr, None)
            .lines()
            .last()
            .unwrap_or("module import check failed")
            .to_string()
    };
    PythonEnvInfo {
        executable: exe.to_string_lossy().into_owned(),
        version,
        freefall_ready: false,
        detail: if detail.is_empty() {
            "module import check failed".into()
        } else {
            detail
        },
    }
}

impl SetupEnvOps for RealSetupEnv {
    fn check_windows_host(&self) -> Result<String, String> {
        #[cfg(windows)]
        {
            crate::win::init()?;
            let _cap = crate::win::capture::WinCapture::new(None)?;
            let _ax = crate::win::ax::WinAx::new()?;
            let ocr_note = match crate::win::ocr::ScopedOcr::new() {
                Ok(_) => "native OCR ready",
                Err(e) => {
                    return Ok(format!("Win32/D3D11/UIA ready (OCR note: {e})"));
                }
            };
            Ok(format!("Win32 + D3D11 capture + UIA + {ocr_note}"))
        }
        #[cfg(not(windows))]
        {
            Err("Windows native host checks run on Windows only (pass --fake)".into())
        }
    }

    fn check_python(&self, explicit: Option<&str>) -> Result<PythonEnvInfo, String> {
        let exe = resolve_python_executable(explicit)?;
        let (ok, stdout, stderr) = run_command_with_timeout(
            &exe,
            &["-c", PYTHON_ENV_PROBE_SCRIPT],
            DEFAULT_PYTHON_CHECK_TIMEOUT,
            &mut || false,
        )?;
        Ok(parse_python_probe_output(&exe, ok, &stdout, &stderr))
    }

    fn check_microphone(&self) -> Result<Vec<String>, String> {
        #[cfg(windows)]
        {
            crate::win::audio::WinPushToTalkMic::new()
                .is_available()
                .map_err(|e| e.to_string())
        }
        #[cfg(not(windows))]
        {
            Err("Windows microphone probing runs on Windows only".into())
        }
    }

    fn check_tts(&self) -> Result<Vec<String>, String> {
        #[cfg(windows)]
        {
            let tts = crate::win::tts::WinSapiTts::new().map_err(|e| e.to_string())?;
            let voices = tts.list_voices().map_err(|e| e.to_string())?;
            Ok(voices.into_iter().map(|v| v.name).collect())
        }
        #[cfg(not(windows))]
        {
            Err("Windows SAPI TTS runs on Windows only".into())
        }
    }

    fn test_ai_connection(&self, cfg: &AiProviderConfig) -> Result<String, String> {
        cfg.validate()
            .map_err(|e| scrub_credentials(&e.to_string(), cfg.api_key.as_ref()))?;
        let req = AiInterpretRequest::new("Read visible screen text");
        let raw = PythonProviderBackend
            .call(cfg, &req)
            .map_err(|e| scrub_credentials(&e.to_string(), cfg.api_key.as_ref()))?;
        let trimmed = scrub_credentials(raw.trim(), cfg.api_key.as_ref());
        let char_count = trimmed.chars().count();
        Ok(format!(
            "connected to {}:{} ({char_count} response chars)",
            cfg.provider.as_str(),
            cfg.model
        ))
    }

    fn test_mcp_config(&self, path: &Path, creds: &[&ApiKey]) -> Result<Vec<McpProbeReport>, String> {
        let cfgs = load_mcp_config_from_path(path).map_err(|e| {
            let mut clean = scrub_credentials(&e.to_string(), None);
            for k in creds {
                clean = scrub_credentials(&clean, Some(k));
            }
            clean
        })?;
        let mut hub = McpHub::new();
        let mut reports = Vec::with_capacity(cfgs.len());
        for cfg in &cfgs {
            let conn = McpServerConnection::connect_stdio(cfg.clone()).map_err(|e| {
                hub.close_all();
                scrub_with_mcp_env(&e.to_string(), &cfgs, creds)
            })?;
            let total_tools = conn.tools().len();
            let permitted_tools = conn.tools().iter().filter(|t| t.permitted).count();
            let read_only_tools = conn
                .tools()
                .iter()
                .filter(|t| t.permitted && t.read_only)
                .count();
            if let Err(e) = hub.register_connection(conn) {
                hub.close_all();
                return Err(scrub_with_mcp_env(&e.to_string(), &cfgs, creds));
            }
            reports.push(McpProbeReport {
                server_id: cfg.id.clone(),
                total_tools,
                permitted_tools,
                read_only_tools,
            });
        }
        hub.close_all();
        Ok(reports)
    }
}

pub struct FakeSetupEnv;

impl SetupEnvOps for FakeSetupEnv {
    fn check_windows_host(&self) -> Result<String, String> {
        Ok("Simulated Windows host (D3D11 + UIA + OCR)".into())
    }

    fn check_python(&self, explicit: Option<&str>) -> Result<PythonEnvInfo, String> {
        let path = explicit
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("fake-python-3.13");
        Ok(PythonEnvInfo {
            executable: path.to_string(),
            version: "3.13.18-fake".into(),
            freefall_ready: true,
            detail: "simulated Python brain environment".into(),
        })
    }

    fn check_microphone(&self) -> Result<Vec<String>, String> {
        Ok(vec!["Fake Microphone (Simulated)".into()])
    }

    fn check_tts(&self) -> Result<Vec<String>, String> {
        Ok(vec!["Fake SAPI Voice".into()])
    }

    fn test_ai_connection(&self, cfg: &AiProviderConfig) -> Result<String, String> {
        cfg.validate()
            .map_err(|e| scrub_credentials(&e.to_string(), cfg.api_key.as_ref()))?;
        Ok(format!(
            "simulated AI connection ok for {}:{}",
            cfg.provider.as_str(),
            cfg.model
        ))
    }

    fn test_mcp_config(&self, path: &Path, creds: &[&ApiKey]) -> Result<Vec<McpProbeReport>, String> {
        let cfgs = load_mcp_config_from_path(path).map_err(|e| {
            let mut clean = scrub_credentials(&e.to_string(), None);
            for k in creds {
                clean = scrub_credentials(&clean, Some(k));
            }
            clean
        })?;
        Ok(cfgs
            .iter()
            .map(|c| McpProbeReport {
                server_id: c.id.clone(),
                total_tools: c.allowed_tools.len(),
                permitted_tools: c.allowed_tools.len(),
                read_only_tools: c.allowed_tools.len(),
            })
            .collect())
    }
}

fn scrub_with_mcp_env(raw: &str, cfgs: &[freefall_client_core::mcp_client::McpServerConfig], creds: &[&ApiKey]) -> String {
    let mut clean = raw.to_string();
    for k in creds {
        clean = scrub_credentials(&clean, Some(k));
    }
    clean = scrub_credentials(&clean, None);
    for cfg in cfgs {
        for (_, sec) in &cfg.env {
            let v = sec.as_str();
            if !v.is_empty() {
                clean = clean.replace(v, "[REDACTED]");
            }
        }
    }
    clean
}

/// Returns true when CLI arguments invoke the standalone Setup Wizard (`setup` / `--setup`).
pub fn is_setup_invocation(args: &[String]) -> bool {
    args.first().map(String::as_str) == Some("setup") || args.iter().any(|a| a == "--setup")
}

/// Parse standalone Setup Wizard flags fail-closed, rejecting API keys or secrets on CLI.
pub fn parse_setup_args(args: &[String]) -> Result<SetupArgs, String> {
    let mut parsed = SetupArgs::default();
    let mut it = args.iter().enumerate();
    while let Some((idx, flag)) = it.next() {
        if idx == 0 && flag == "setup" {
            continue;
        }
        let mut next_val = || {
            it.next()
                .map(|(_, v)| v.clone())
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match flag.as_str() {
            "--setup" => {}
            "--non-interactive" | "--check" => parsed.non_interactive = true,
            "--reset" => parsed.reset = true,
            "--fake" => parsed.fake = true,
            "--config-path" => {
                let raw = next_val()?;
                if raw.trim().is_empty() {
                    return Err("--config-path requires a non-empty file path".into());
                }
                parsed.config_path = Some(PathBuf::from(raw.trim()));
            }
            "--python" => {
                let raw = next_val()?;
                if raw.trim().is_empty() {
                    return Err("--python requires a non-empty interpreter path".into());
                }
                parsed.python = Some(raw.trim().to_string());
            }
            "--api-key" | "--key" | "--token" | "--password" | "--secret" => {
                return Err(format!(
                    "{flag} is rejected for security: enter secrets via interactive masked prompt or environment variables"
                ));
            }
            "--help" | "-h" => return Err(SETUP_USAGE.into()),
            other => return Err(format!("unknown setup argument {other}\n{SETUP_USAGE}")),
        }
    }
    Ok(parsed)
}

fn default_cred_store(fake: bool) -> Box<dyn CredentialStore> {
    if fake {
        return Box::new(EnvOnlyCredentialStore);
    }
    #[cfg(windows)]
    {
        Box::new(WinCredStore::new())
    }
    #[cfg(not(windows))]
    {
        Box::new(EnvOnlyCredentialStore)
    }
}

fn zero_string(mut s: String) {
    // SAFETY: volatile zeroing of owned String bytes prior to deallocation.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
}

#[cfg(windows)]
struct ConsoleEchoGuard {
    handle: *mut std::ffi::c_void,
    original_mode: u32,
    active: bool,
}

#[cfg(windows)]
impl ConsoleEchoGuard {
    fn disable_echo() -> Option<Self> {
        const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
        const ENABLE_ECHO_INPUT: u32 = 0x0004;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetStdHandle(n_std_handle: u32) -> *mut std::ffi::c_void;
            fn GetConsoleMode(h_console_handle: *mut std::ffi::c_void, lp_mode: *mut u32) -> i32;
            fn SetConsoleMode(h_console_handle: *mut std::ffi::c_void, dw_mode: u32) -> i32;
        }
        // SAFETY: queries standard input handle and temporarily clears ENABLE_ECHO_INPUT when attached to a Win32 console.
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            if h.is_null() || h as isize == -1 {
                return None;
            }
            let mut mode = 0u32;
            if GetConsoleMode(h, &mut mode) == 0 {
                return None;
            }
            if SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT) == 0 {
                return None;
            }
            Some(ConsoleEchoGuard {
                handle: h,
                original_mode: mode,
                active: true,
            })
        }
    }
}

#[cfg(windows)]
impl Drop for ConsoleEchoGuard {
    fn drop(&mut self) {
        if self.active {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn SetConsoleMode(h_console_handle: *mut std::ffi::c_void, dw_mode: u32) -> i32;
            }
            // SAFETY: restores the original Win32 console input mode captured in `disable_echo`.
            unsafe {
                let _ = SetConsoleMode(self.handle, self.original_mode);
            }
        }
    }
}

fn read_secret_line(
    prompt: &str,
    reader: &mut dyn BufRead,
    out: &mut dyn Write,
    mask_console_echo: bool,
) -> io::Result<Option<String>> {
    let _ = write!(out, "{prompt}");
    let _ = out.flush();

    #[cfg(windows)]
    let _guard = if mask_console_echo {
        ConsoleEchoGuard::disable_echo()
    } else {
        None
    };
    #[cfg(not(windows))]
    let _ = mask_console_echo;

    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if mask_console_echo {
        let _ = writeln!(out);
    }
    if n == 0 {
        zero_string(line);
        return Ok(None);
    }
    let trimmed = line.trim().to_string();
    zero_string(line);
    Ok(Some(trimmed))
}

fn prompt_line(prompt: &str, default: &str, reader: &mut dyn BufRead, out: &mut dyn Write) -> io::Result<Option<String>> {
    if default.is_empty() {
        let _ = write!(out, "{prompt}: ");
    } else {
        let _ = write!(out, "{prompt} [{default}]: ");
    }
    let _ = out.flush();
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let t = line.trim();
    if t.is_empty() {
        Ok(Some(default.to_string()))
    } else {
        Ok(Some(t.to_string()))
    }
}

fn prompt_yes_no(prompt: &str, default: bool, reader: &mut dyn BufRead, out: &mut dyn Write) -> io::Result<Option<bool>> {
    let tag = if default { "Y/n" } else { "y/N" };
    let _ = write!(out, "{prompt} [{tag}]: ");
    let _ = out.flush();
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let t = line.trim().to_ascii_lowercase();
    if t.is_empty() {
        return Ok(Some(default));
    }
    match t.as_str() {
        "y" | "yes" => Ok(Some(true)),
        "n" | "no" => Ok(Some(false)),
        _ => Ok(Some(default)),
    }
}

/// Standalone entry point for `freefall-windows setup` / `--setup`.
pub fn main_with_args(raw_args: &[String]) -> i32 {
    let args = match parse_setup_args(raw_args) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            return 2;
        }
    };
    let stdin = io::stdin();
    let is_tty = stdin.is_terminal();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut out = stdout.lock();
    let mut err_out = stderr.lock();
    let mut store = default_cred_store(args.fake);
    if args.fake {
        let env = FakeSetupEnv;
        run_setup_with_ops(
            &args,
            &env,
            store.as_mut(),
            is_tty,
            &mut reader,
            &mut out,
            &mut err_out,
        )
    } else {
        let env = RealSetupEnv;
        run_setup_with_ops(
            &args,
            &env,
            store.as_mut(),
            is_tty,
            &mut reader,
            &mut out,
            &mut err_out,
        )
    }
}

fn resolve_target_path(explicit: Option<&Path>) -> Result<PathBuf, String> {
    match explicit {
        Some(p) => Ok(p.to_path_buf()),
        None => default_setup_profile_path(),
    }
}

pub fn reset_saved_setup(
    profile_path: &Path,
    store: &mut dyn CredentialStore,
    out: &mut dyn Write,
) -> Result<(), String> {
    if profile_path.exists() {
        std::fs::remove_file(profile_path).map_err(|e| format!("failed to remove {}: {e}", profile_path.display()))?;
        let _ = writeln!(out, "[Reset] removed profile {}", profile_path.display());
    } else {
        let _ = writeln!(out, "[Reset] no saved profile at {}", profile_path.display());
    }
    for kind in [AiProviderKind::OpenAi, AiProviderKind::Gemini] {
        store.delete_secret(kind)?;
        let _ = writeln!(
            out,
            "[Reset] cleared {} secret entry in {}",
            kind.as_str(),
            store.backend_name()
        );
    }
    Ok(())
}

/// Run validation checks and return `(all_required_ok, python_probe_result)`.
fn run_environment_checks_with_python(
    env: &dyn SetupEnvOps,
    explicit_python: Option<&str>,
    out: &mut dyn Write,
) -> (bool, Result<PythonEnvInfo, String>) {
    let mut ok = true;
    let _ = writeln!(out, "\n[1/5] Environment Validation");
    match env.check_windows_host() {
        Ok(desc) => {
            let _ = writeln!(out, "  [OK]   Windows Host : {desc}");
        }
        Err(e) => {
            ok = false;
            let _ = writeln!(out, "  [FAIL] Windows Host : {e}");
        }
    }
    let py_result = env.check_python(explicit_python);
    match &py_result {
        Ok(py) => {
            let tag = if py.freefall_ready { "[OK]  " } else { "[WARN]" };
            if !py.freefall_ready {
                ok = false;
            }
            let _ = writeln!(
                out,
                "  {tag} Python       : {} (v{}, {})",
                py.executable, py.version, py.detail
            );
        }
        Err(e) => {
            ok = false;
            let _ = writeln!(out, "  [FAIL] Python       : {e}");
        }
    }
    match env.check_microphone() {
        Ok(devs) => {
            let _ = writeln!(out, "  [OK]   Microphone   : {} device(s) detected", devs.len());
        }
        Err(e) => {
            let _ = writeln!(out, "  [WARN] Microphone   : {e} (text mode works without mic)");
        }
    }
    match env.check_tts() {
        Ok(voices) => {
            let _ = writeln!(out, "  [OK]   Windows TTS  : {} SAPI voice(s) available", voices.len());
        }
        Err(e) => {
            let _ = writeln!(out, "  [WARN] Windows TTS  : {e} (text fallback remains available)");
        }
    }
    (ok, py_result)
}

/// Run validation checks and return `all_required_ok`.
fn run_environment_checks(
    env: &dyn SetupEnvOps,
    explicit_python: Option<&str>,
    out: &mut dyn Write,
) -> bool {
    run_environment_checks_with_python(env, explicit_python, out).0
}

fn run_non_interactive_check(
    args: &SetupArgs,
    profile_path: &Path,
    env: &dyn SetupEnvOps,
    store: &dyn CredentialStore,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
) -> i32 {
    let _ = writeln!(out, "=== Freefall Setup Check (non-interactive) ===");
    let _ = writeln!(out, "Profile Path: {}", profile_path.display());
    let (mut env_ok, initial_py) = run_environment_checks_with_python(env, args.python.as_deref(), out);

    let profile = if profile_path.exists() {
        match SetupProfile::load_from_path(profile_path) {
            Ok(p) => {
                let _ = writeln!(
                    out,
                    "  [OK]   Saved Profile: version={} mode={} ai={} offline_planner={}",
                    p.version, p.default_mode, p.ai_provider, p.offline_planner
                );
                p
            }
            Err(e) => {
                let _ = writeln!(err_out, "  [FAIL] Saved Profile: {e}");
                return 1;
            }
        }
    } else {
        let _ = writeln!(
            out,
            "  [INFO] Saved Profile: not created yet (run `freefall-windows setup` interactively)"
        );
        SetupProfile::default()
    };

    let py_override = args.python.as_deref().or(profile.python_path.as_deref());
    let py_result = if py_override == args.python.as_deref() {
        initial_py
    } else {
        env.check_python(py_override)
    };
    let resolved_py = match py_result {
        Ok(info) if info.freefall_ready => Some(info.executable),
        Ok(info) => {
            if !profile.offline_planner {
                env_ok = false;
            }
            let _ = writeln!(out, "  [WARN] Brain Python : {} ({})", info.executable, info.detail);
            Some(info.executable)
        }
        Err(e) => {
            if !profile.offline_planner {
                env_ok = false;
            }
            let _ = writeln!(out, "  [WARN] Brain Python : {e}");
            None
        }
    };

    let provider = profile.parsed_ai_provider().unwrap_or(AiProviderKind::OpenAi);
    let (key, src) = resolve_api_key_with_store(provider, store, profile.use_saved_credentials);
    let _ = writeln!(
        out,
        "  [INFO] Credential   : {} ({})",
        provider.as_str(),
        redact_key_status(key.as_ref(), src)
    );
    if !profile.offline_planner && key.is_none() {
        let _ = writeln!(
            out,
            "  [INFO] Note         : API key missing for {}; offline planner still works (--offline-planner)",
            provider.as_str()
        );
    }

    if let Some(mcp_raw) = &profile.mcp_config_path {
        let creds: Vec<&ApiKey> = key.iter().collect();
        match env.test_mcp_config(Path::new(mcp_raw), &creds) {
            Ok(reports) => {
                let _ = writeln!(out, "  [OK]   MCP Config   : {} server(s) verified", reports.len());
            }
            Err(e) => {
                env_ok = false;
                let _ = writeln!(err_out, "  [FAIL] MCP Config   : {e}");
            }
        }
    }
    let _ = resolved_py;
    if env_ok { 0 } else { 1 }
}

/// Interactive setup wizard implementation reusable from both standalone CLI and REPL `/setup`.
#[allow(clippy::too_many_arguments)]
pub fn run_interactive_wizard(
    profile_path: &Path,
    initial_python: Option<&str>,
    env: &dyn SetupEnvOps,
    store: &mut dyn CredentialStore,
    mask_console_echo: bool,
    reader: &mut dyn BufRead,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
) -> Result<Option<SetupProfile>, String> {
    let _ = writeln!(out, "=== Freefall Windows First-Run Setup Wizard ===");
    let _ = writeln!(out, "Profile Path: {}", profile_path.display());
    let _ = writeln!(out, "Security    : API keys are NEVER written to config JSON; stored in {} only if chosen.", store.backend_name());

    let mut profile = if profile_path.exists() {
        match SetupProfile::load_from_path(profile_path) {
            Ok(existing) => {
                let _ = writeln!(out, "Loaded existing setup profile (version={}).", existing.version);
                existing
            }
            Err(e) => {
                let _ = writeln!(err_out, "[Warn] ignoring invalid existing profile: {e}");
                SetupProfile::default()
            }
        }
    } else {
        SetupProfile::default()
    };

    if let Some(py) = initial_python {
        profile.python_path = Some(py.trim().to_string());
    }

    // Step 1: Environment checks
    let _ = run_environment_checks(env, profile.python_path.as_deref(), out);

    // Step 2: Mode & Python
    let _ = writeln!(out, "\n[2/5] Execution Mode & Python Runtime");
    let default_mode = profile.default_mode.clone();
    loop {
        let Some(raw) = prompt_line(
            "Default mode (dry-run / guide / background; drive blocked)",
            &default_mode,
            reader,
            out,
        )
        .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        let norm = raw.trim().to_ascii_lowercase();
        if norm == "drive" {
            let _ = writeln!(out, "  [Rejected] Drive mode is disabled in CLI/wizard for safety.");
            continue;
        }
        if matches!(norm.as_str(), "dry-run" | "dry_run" | "guide" | "background") {
            profile.default_mode = norm.replace('_', "-");
            break;
        }
        let _ = writeln!(out, "  [Invalid] Choose dry-run, guide, or background.");
    }

    let current_py = profile.python_path.clone().unwrap_or_default();
    let py_prompt = if current_py.is_empty() {
        "Optional explicit Python path (Enter to auto-detect)"
    } else {
        "Python path (type 'auto' to clear override)"
    };
    let Some(py_ans) = prompt_line(py_prompt, &current_py, reader, out).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let py_trimmed = py_ans.trim();
    if py_trimmed.eq_ignore_ascii_case("auto") || py_trimmed.is_empty() {
        profile.python_path = None;
    } else {
        match env.check_python(Some(py_trimmed)) {
            Ok(info) => {
                let _ = writeln!(out, "  [OK] Verified Python {} at {}", info.version, info.executable);
                profile.python_path = Some(info.executable);
            }
            Err(e) => {
                let _ = writeln!(out, "  [Warn] {e} (saving path anyway; verify before online AI runs)");
                profile.python_path = Some(py_trimmed.to_string());
            }
        }
    }

    // Step 3: AI Provider & Credentials
    let _ = writeln!(out, "\n[3/5] AI Provider & Secure Credentials");
    let ai_default = if profile.offline_planner {
        "offline"
    } else {
        profile.ai_provider.as_str()
    };
    let mut session_key: Option<ApiKey> = None;
    loop {
        let Some(choice) = prompt_line(
            "AI engine (offline / openai / gemini)",
            ai_default,
            reader,
            out,
        )
        .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        match choice.trim().to_ascii_lowercase().as_str() {
            "offline" | "offline-planner" => {
                profile.offline_planner = true;
                profile.ai_model = None;
                profile.ai_endpoint = None;
                break;
            }
            "openai" | "gemini" => {
                profile.offline_planner = false;
                profile.ai_provider = choice.trim().to_ascii_lowercase();
                let kind = profile.parsed_ai_provider()?;
                let default_model = profile
                    .ai_model
                    .as_deref()
                    .filter(|_| choice.eq_ignore_ascii_case(&profile.ai_provider))
                    .unwrap_or_else(|| kind.default_model())
                    .to_string();
                let Some(model_ans) = prompt_line("AI model", &default_model, reader, out).map_err(|e| e.to_string())?
                else {
                    return Ok(None);
                };
                profile.ai_model = Some(model_ans.trim().to_string());

                let ep_default = profile.ai_endpoint.clone().unwrap_or_default();
                loop {
                    let Some(ep_ans) = prompt_line(
                        "Optional custom HTTPS endpoint (or 'default')",
                        if ep_default.is_empty() { "default" } else { &ep_default },
                        reader,
                        out,
                    )
                    .map_err(|e| e.to_string())?
                    else {
                        return Ok(None);
                    };
                    let ep_t = ep_ans.trim();
                    if ep_t.is_empty() || ep_t.eq_ignore_ascii_case("default") {
                        profile.ai_endpoint = None;
                        break;
                    }
                    match validate_endpoint(ep_t) {
                        Ok(()) => {
                            profile.ai_endpoint = Some(ep_t.to_string());
                            break;
                        }
                        Err(e) => {
                            let _ = writeln!(out, "  [Invalid] {e}");
                        }
                    }
                }

                // Credential configuration
                let (existing_key, src) = resolve_api_key_with_store(kind, store, true);
                let _ = writeln!(
                    out,
                    "  Current {} credential: {}",
                    kind.primary_env_var(),
                    redact_key_status(existing_key.as_ref(), src)
                );
                let cred_default = match src {
                    ApiKeySource::Environment | ApiKeySource::CredentialStore => "keep",
                    _ => "skip",
                };
                let Some(cred_action) = prompt_line(
                    "Credential action (keep / enter / clear / skip)",
                    cred_default,
                    reader,
                    out,
                )
                .map_err(|e| e.to_string())?
                else {
                    return Ok(None);
                };
                match cred_action.trim().to_ascii_lowercase().as_str() {
                    "enter" | "set" => {
                        let Some(raw_secret) = read_secret_line(
                            &format!("Enter {} (input hidden): ", kind.primary_env_var()),
                            reader,
                            out,
                            mask_console_echo,
                        )
                        .map_err(|e| e.to_string())?
                        else {
                            return Ok(None);
                        };
                        match ApiKey::new(raw_secret) {
                            Ok(k) => {
                                let save_secure = prompt_yes_no(
                                    &format!("Save securely in {} (encrypted per-user, never in JSON)?", store.backend_name()),
                                    true,
                                    reader,
                                    out,
                                )
                                .map_err(|e| e.to_string())?
                                .unwrap_or(false);
                                if save_secure {
                                    store.save_secret(kind, &k)?;
                                    profile.use_saved_credentials = true;
                                    let _ = writeln!(out, "  [OK] Credential saved in {}.", store.backend_name());
                                } else {
                                    let _ = writeln!(out, "  [OK] Using credential only for connection test (not persisted).");
                                }
                                session_key = Some(k);
                            }
                            Err(e) => {
                                let _ = writeln!(out, "  [Rejected] {e}");
                            }
                        }
                    }
                    "clear" | "delete" => {
                        store.delete_secret(kind)?;
                        profile.use_saved_credentials = false;
                        let _ = writeln!(out, "  [OK] Cleared saved credential in {}.", store.backend_name());
                    }
                    "keep" => {
                        if matches!(src, ApiKeySource::CredentialStore) {
                            profile.use_saved_credentials = true;
                        }
                        session_key = existing_key;
                    }
                    _ => {
                        session_key = existing_key;
                    }
                }

                if let Some(ref test_key) = session_key {
                    if let Some(true) = prompt_yes_no("Run AI provider connection test now?", true, reader, out)
                        .map_err(|e| e.to_string())?
                    {
                        let mut cfg = AiProviderConfig::new(kind);
                        if let Some(m) = &profile.ai_model {
                            cfg.model = m.clone();
                        }
                        cfg.endpoint = profile.ai_endpoint.clone();
                        cfg.python_bin = profile.python_path.clone();
                        cfg.api_key = Some(test_key.clone());
                        if let Some(py) = env.check_python(cfg.python_bin.as_deref()).ok().map(|i| i.executable) {
                            cfg.python_bin = Some(py);
                        }
                        match env.test_ai_connection(&cfg) {
                            Ok(msg) => {
                                let _ = writeln!(out, "  [OK]   AI Connection Test: {msg}");
                            }
                            Err(e) => {
                                let _ = writeln!(out, "  [WARN] AI Connection Test failed: {}", scrub_credentials(&e, Some(test_key)));
                            }
                        }
                    }
                }
                break;
            }
            _ => {
                let _ = writeln!(out, "  [Invalid] Choose offline, openai, or gemini.");
            }
        }
    }

    // Step 4: Voice, STT & TTS consent
    let _ = writeln!(out, "\n[4/5] Voice, Speech-to-Text & TTS Consent");
    profile.mic_consent = prompt_yes_no(
        "Allow push-to-talk microphone capture during `/voice`?",
        profile.mic_consent,
        reader,
        out,
    )
    .map_err(|e| e.to_string())?
    .unwrap_or(false);

    if profile.mic_consent {
        let stt_def = profile.stt_provider.clone();
        loop {
            let Some(ans) = prompt_line("STT backend (whisper-local / openai / gemini)", &stt_def, reader, out)
                .map_err(|e| e.to_string())?
            else {
                return Ok(None);
            };
            if let Some(kind) = SttProviderKind::parse(&ans).filter(|k| *k != SttProviderKind::Fake) {
                profile.stt_provider = kind.as_str().to_string();
                break;
            }
            let _ = writeln!(out, "  [Invalid] Choose whisper-local, openai, or gemini.");
        }
        let is_cloud_stt = profile.parsed_stt_provider()? != SttProviderKind::WhisperLocal;
        if is_cloud_stt {
            profile.cloud_stt_consent = prompt_yes_no(
                "Grant explicit cloud STT consent to upload recorded speech audio?",
                profile.cloud_stt_consent,
                reader,
                out,
            )
            .map_err(|e| e.to_string())?
            .unwrap_or(false);
        } else {
            profile.cloud_stt_consent = false;
        }
        profile.confirm_transcript = prompt_yes_no(
            "Require transcript confirmation before executing voice instructions?",
            profile.confirm_transcript,
            reader,
            out,
        )
        .map_err(|e| e.to_string())?
        .unwrap_or(true);
    } else {
        profile.cloud_stt_consent = false;
    }

    profile.tts_enabled = prompt_yes_no(
        "Enable Windows SAPI text-to-speech summaries by default?",
        profile.tts_enabled,
        reader,
        out,
    )
    .map_err(|e| e.to_string())?
    .unwrap_or(false);

    // Step 5: MCP configuration (optional)
    let _ = writeln!(out, "\n[5/5] MCP Configuration (Optional)");
    let mcp_def = profile
        .mcp_config_path
        .clone()
        .unwrap_or_else(|| "none".to_string());
    let Some(mcp_ans) = prompt_line(
        "Explicit MCP config JSON path (or 'none')",
        &mcp_def,
        reader,
        out,
    )
    .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let mcp_trimmed = mcp_ans.trim();
    if mcp_trimmed.is_empty() || mcp_trimmed.eq_ignore_ascii_case("none") {
        profile.mcp_config_path = None;
    } else {
        let creds: Vec<&ApiKey> = session_key.iter().collect();
        match load_mcp_config_from_path(Path::new(mcp_trimmed)) {
            Ok(cfgs) => {
                let _ = writeln!(out, "  [OK] MCP schema valid ({} server(s) declared)", cfgs.len());
                profile.mcp_config_path = Some(mcp_trimmed.to_string());
                if !cfgs.is_empty()
                    && prompt_yes_no("Test MCP server handshake & tool discovery now?", true, reader, out)
                        .map_err(|e| e.to_string())?
                        == Some(true)
                {
                    match env.test_mcp_config(Path::new(mcp_trimmed), &creds) {
                        Ok(reports) => {
                            for rep in &reports {
                                let _ = writeln!(
                                    out,
                                    "  [OK]   MCP {:?}: {} tool(s) ({} permitted, {} read-only)",
                                    rep.server_id, rep.total_tools, rep.permitted_tools, rep.read_only_tools
                                );
                            }
                        }
                        Err(e) => {
                            let _ = writeln!(out, "  [WARN] MCP probe failed: {e}");
                        }
                    }
                }
            }
            Err(e) => {
                let clean = creds.iter().fold(scrub_credentials(&e.to_string(), None), |acc, k| {
                    scrub_credentials(&acc, Some(k))
                });
                let _ = writeln!(out, "  [WARN] invalid MCP config ignored: {clean}");
            }
        }
    }

    profile.version = SETUP_PROFILE_VERSION;
    profile.validate()?;
    // Verify STT/TTS consistency too before persisting
    let stt_kind = profile.parsed_stt_provider()?;
    let _stt_probe = SttConfig::new(stt_kind);
    if profile.tts_enabled {
        let tts_probe = TtsConfig {
            enabled: true,
            provider: TtsProviderKind::WindowsNative,
            voice: profile.tts_voice.clone(),
            rate: profile.tts_rate,
            volume: profile.tts_volume,
            ..Default::default()
        };
        tts_probe.validate().map_err(|e| e.to_string())?;
    }

    profile.save_to_path(profile_path)?;
    let _ = writeln!(out, "\n[Saved] Setup profile written to {} (0 secrets stored in JSON).", profile_path.display());
    Ok(Some(profile))
}

/// Core testable entry point for standalone `setup`.
pub fn run_setup_with_ops(
    args: &SetupArgs,
    env: &dyn SetupEnvOps,
    store: &mut dyn CredentialStore,
    mask_console_echo: bool,
    reader: &mut dyn BufRead,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
) -> i32 {
    let profile_path = match resolve_target_path(args.config_path.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(err_out, "error: {e}");
            return 2;
        }
    };

    if args.reset {
        return match reset_saved_setup(&profile_path, store, out) {
            Ok(()) => 0,
            Err(e) => {
                let _ = writeln!(err_out, "error: {e}");
                1
            }
        };
    }

    if args.non_interactive {
        return run_non_interactive_check(args, &profile_path, env, store, out, err_out);
    }

    match run_interactive_wizard(
        &profile_path,
        args.python.as_deref(),
        env,
        store,
        mask_console_echo,
        reader,
        out,
        err_out,
    ) {
        Ok(Some(_)) => 0,
        Ok(None) => {
            let _ = writeln!(out, "[Setup] cancelled before saving.");
            1
        }
        Err(e) => {
            let _ = writeln!(err_out, "error: {e}");
            1
        }
    }
}

/// Execute `/setup [sub]` inside the active REPL without exposing secrets.
#[allow(clippy::too_many_arguments)]
pub fn run_repl_setup_command(
    sub_arg: Option<&str>,
    profile_path: &Path,
    env: &dyn SetupEnvOps,
    store: &mut dyn CredentialStore,
    mask_console_echo: bool,
    reader: &mut dyn BufRead,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
) -> Result<Option<SetupProfile>, String> {
    let mut sub_args = Vec::new();
    if let Some(raw) = sub_arg {
        sub_args = raw.split_whitespace().map(str::to_string).collect();
    }
    let parsed = parse_setup_args(&sub_args)?;
    let target = parsed
        .config_path
        .clone()
        .unwrap_or_else(|| profile_path.to_path_buf());
    if parsed.reset {
        reset_saved_setup(&target, store, out)?;
        return Ok(None);
    }
    if parsed.non_interactive {
        let code = run_non_interactive_check(&parsed, &target, env, store, out, err_out);
        if code != 0 {
            return Err("setup check reported one or more issues".into());
        }
        return if target.exists() {
            Ok(Some(SetupProfile::load_from_path(&target)?))
        } else {
            Ok(None)
        };
    }
    run_interactive_wizard(
        &target,
        parsed.python.as_deref(),
        env,
        store,
        mask_console_echo,
        reader,
        out,
        err_out,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Default)]
    struct MemoryCredStore {
        secrets: HashMap<&'static str, ApiKey>,
    }

    impl CredentialStore for MemoryCredStore {
        fn backend_name(&self) -> &'static str {
            "In-Memory Test Store"
        }
        fn load_secret(&self, provider: AiProviderKind) -> Result<Option<ApiKey>, String> {
            Ok(self.secrets.get(provider.primary_env_var()).cloned())
        }
        fn save_secret(&mut self, provider: AiProviderKind, key: &ApiKey) -> Result<(), String> {
            self.secrets.insert(provider.primary_env_var(), key.clone());
            Ok(())
        }
        fn delete_secret(&mut self, _provider: AiProviderKind) -> Result<(), String> {
            Ok(())
        }
    }

    struct CountingCredStore {
        secrets: HashMap<&'static str, ApiKey>,
        deleted: Vec<&'static str>,
    }

    impl CountingCredStore {
        fn new() -> Self {
            Self {
                secrets: HashMap::new(),
                deleted: Vec::new(),
            }
        }
    }

    impl CredentialStore for CountingCredStore {
        fn backend_name(&self) -> &'static str {
            "Counting Test Store"
        }
        fn load_secret(&self, provider: AiProviderKind) -> Result<Option<ApiKey>, String> {
            Ok(self.secrets.get(provider.primary_env_var()).cloned())
        }
        fn save_secret(&mut self, provider: AiProviderKind, key: &ApiKey) -> Result<(), String> {
            self.secrets.insert(provider.primary_env_var(), key.clone());
            Ok(())
        }
        fn delete_secret(&mut self, provider: AiProviderKind) -> Result<(), String> {
            if !self.deleted.contains(&provider.primary_env_var()) {
                self.deleted.push(provider.primary_env_var());
            }
            Ok(())
        }
    }

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!("freefall-setup-test-{name}-{}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            TempDirGuard(dir)
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct MockSetupEnv {
        fail_python: bool,
        ai_result: Result<String, String>,
    }
    impl Default for MockSetupEnv {
        fn default() -> Self {
            Self {
                fail_python: false,
                ai_result: Ok("connected to openai:gpt-4o-mini (42 response chars)".into()),
            }
        }
    }
    impl SetupEnvOps for MockSetupEnv {
        fn check_windows_host(&self) -> Result<String, String> {
            Ok("Win32 + D3D11 + UIA + OCR ok".into())
        }
        fn check_python(&self, explicit: Option<&str>) -> Result<PythonEnvInfo, String> {
            if self.fail_python {
                return Err("python missing".into());
            }
            Ok(PythonEnvInfo {
                executable: explicit.unwrap_or("C:\\test\\python.exe").into(),
                version: "3.13.18".into(),
                freefall_ready: true,
                detail: "freefall import ok".into(),
            })
        }
        fn check_microphone(&self) -> Result<Vec<String>, String> {
            Ok(vec!["Test Mic".into()])
        }
        fn check_tts(&self) -> Result<Vec<String>, String> {
            Ok(vec!["Test Voice".into()])
        }
        fn test_ai_connection(&self, cfg: &AiProviderConfig) -> Result<String, String> {
            self.ai_result
                .as_ref()
                .cloned()
                .map_err(|e| scrub_credentials(e, cfg.api_key.as_ref()))
        }
        fn test_mcp_config(&self, path: &Path, creds: &[&ApiKey]) -> Result<Vec<McpProbeReport>, String> {
            let cfgs = load_mcp_config_from_path(path).map_err(|e| {
                creds.iter().fold(e.to_string(), |acc, k| scrub_credentials(&acc, Some(k)))
            })?;
            Ok(cfgs
                .iter()
                .map(|c| McpProbeReport {
                    server_id: c.id.clone(),
                    total_tools: c.allowed_tools.len(),
                    permitted_tools: c.allowed_tools.len(),
                    read_only_tools: c.allowed_tools.len(),
                })
                .collect())
        }
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn parse_setup_args_parses_flags_and_rejects_secrets() {
        assert!(is_setup_invocation(&s(&["setup"])));
        assert!(is_setup_invocation(&s(&["--setup", "--check"])));
        assert!(!is_setup_invocation(&s(&["--fake", "--brain", "ws://127.0.0.1:9000"])));

        let parsed = parse_setup_args(&s(&[
            "setup",
            "--non-interactive",
            "--config-path",
            "C:\\temp\\setup.json",
            "--fake",
        ]))
        .unwrap();
        assert!(parsed.non_interactive);
        assert!(parsed.fake);
        assert_eq!(parsed.config_path, Some(PathBuf::from("C:\\temp\\setup.json")));

        let err = parse_setup_args(&s(&["setup", "--api-key", "sk-secret-leak"])).unwrap_err();
        assert!(err.contains("rejected for security"));
        assert!(!err.contains("sk-secret-leak"));
    }

    #[test]
    fn non_interactive_check_validates_fake_env_and_respects_missing_profile() {
        let dir = TempDirGuard::new("check");
        let cfg_path = dir.0.join("setup.json");
        let args = parse_setup_args(&s(&[
            "setup",
            "--check",
            "--fake",
            "--config-path",
            cfg_path.to_str().unwrap(),
        ]))
        .unwrap();

        let mut store = MemoryCredStore::default();
        let mut reader = Cursor::new(Vec::<u8>::new());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_setup_with_ops(
            &args,
            &FakeSetupEnv,
            &mut store,
            false,
            &mut reader,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
        assert!(!cfg_path.exists());
    }

    #[test]
    fn interactive_wizard_saves_profile_and_stores_secret_outside_json() {
        let dir = TempDirGuard::new("wizard-save");
        let cfg_path = dir.0.join("windows-setup.json");
        let secret = "sk-test-wizard-super-secret-98765";

        let input = format!(
            "drive\n\
             guide\n\
             \n\
             openai\n\
             gpt-4o-mini\n\
             default\n\
             enter\n\
             {secret}\n\
             y\n\
             y\n\
             y\n\
             openai\n\
             y\n\
             y\n\
             n\n\
             none\n"
        );
        let args = parse_setup_args(&s(&[
            "setup",
            "--config-path",
            cfg_path.to_str().unwrap(),
        ]))
        .unwrap();

        let mut store = MemoryCredStore::default();
        let mut reader = Cursor::new(input.into_bytes());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_setup_with_ops(
            &args,
            &MockSetupEnv::default(),
            &mut store,
            false,
            &mut reader,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "err={}", String::from_utf8_lossy(&err));

        let stdout = String::from_utf8_lossy(&out);
        assert!(stdout.contains("Drive mode is disabled"), "stdout={stdout}");
        assert!(stdout.contains("AI Connection Test: connected to openai:gpt-4o-mini"), "stdout={stdout}");
        assert!(!stdout.contains(secret), "secret leaked into stdout!");

        let json_raw = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(!json_raw.contains(secret), "secret leaked into JSON config!");

        let saved = SetupProfile::load_from_path(&cfg_path).unwrap();
        assert_eq!(saved.default_mode, "guide");
        assert_eq!(saved.ai_provider, "openai");
        assert!(!saved.offline_planner);
        assert!(saved.use_saved_credentials);
        assert!(saved.mic_consent);
        assert_eq!(saved.stt_provider, "openai");
        assert!(saved.cloud_stt_consent);
        assert!(saved.confirm_transcript);
        assert!(!saved.tts_enabled);
        assert_eq!(
            store.load_secret(AiProviderKind::OpenAi).unwrap().unwrap().as_str(),
            secret
        );
    }

    #[test]
    fn ai_connection_failure_and_reset_scrub_credentials_and_delete_files() {
        let dir = TempDirGuard::new("reset-scrub");
        let cfg_path = dir.0.join("windows-setup.json");
        let profile = SetupProfile {
            default_mode: "background".into(),
            ..Default::default()
        };
        profile.save_to_path(&cfg_path).unwrap();

        let env = MockSetupEnv {
            fail_python: false,
            ai_result: Err("HTTP 401 Authorization: Bearer sk-leak-check-12345 denied".into()),
        };
        let mut cfg = AiProviderConfig::new(AiProviderKind::OpenAi);
        cfg.api_key = Some(ApiKey::new("sk-leak-check-12345").unwrap());
        let err = env.test_ai_connection(&cfg).unwrap_err();
        assert!(!err.contains("sk-leak-check-12345"));
        assert!(err.contains("[REDACTED]"));

        let mut store = CountingCredStore::new();
        let args = parse_setup_args(&s(&[
            "setup",
            "--reset",
            "--config-path",
            cfg_path.to_str().unwrap(),
        ]))
        .unwrap();
        let mut reader = Cursor::new(Vec::<u8>::new());
        let mut out = Vec::new();
        let mut err_out = Vec::new();
        let code = run_setup_with_ops(
            &args,
            &FakeSetupEnv,
            &mut store,
            false,
            &mut reader,
            &mut out,
            &mut err_out,
        );
        assert_eq!(code, 0);
        assert!(!cfg_path.exists());
        assert_eq!(store.deleted, vec!["OPENAI_API_KEY", "GEMINI_API_KEY"]);
    }

    #[test]
    fn sec_l3_python_probe_terminates_on_timeout_and_cancellation() {
        if let Ok(py) = resolve_python_executable(None) {
            let err_to = run_command_with_timeout(
                &py,
                &["-c", "import time; time.sleep(5)"],
                Duration::from_millis(80),
                &mut || false,
            )
            .unwrap_err();
            assert!(err_to.contains("timed out"), "{err_to}");

            let err_cancel = run_command_with_timeout(
                &py,
                &["-c", "import time; time.sleep(5)"],
                Duration::from_secs(5),
                &mut || true,
            )
            .unwrap_err();
            assert!(err_cancel.contains("cancelled"), "{err_cancel}");
        }
    }

    #[test]
    fn perf06_single_python_probe_parser_and_deduplicated_non_interactive_check() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let exe = Path::new("C:\\py\\python.exe");
        let ready = parse_python_probe_output(exe, true, "3.13.13\nFREEFALL_READY\n", "");
        assert!(ready.freefall_ready);
        assert_eq!(ready.version, "3.13.13");

        let import_err = parse_python_probe_output(
            exe,
            true,
            "3.13.13\nFREEFALL_ERR:ModuleNotFoundError: No module named 'freefall'\n",
            "",
        );
        assert!(!import_err.freefall_ready);
        assert_eq!(import_err.version, "3.13.13");
        assert!(import_err.detail.contains("No module named 'freefall'"));

        let crash_err = parse_python_probe_output(exe, false, "", "Fatal Python error: init\n");
        assert!(!crash_err.freefall_ready);
        assert_eq!(crash_err.version, "unknown");
        assert!(crash_err.detail.contains("Fatal Python error"));

        struct CountingPyEnv {
            calls: AtomicUsize,
        }
        impl SetupEnvOps for CountingPyEnv {
            fn check_windows_host(&self) -> Result<String, String> {
                Ok("OK".into())
            }
            fn check_python(&self, _explicit: Option<&str>) -> Result<PythonEnvInfo, String> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(PythonEnvInfo {
                    executable: "fake-python.exe".into(),
                    version: "3.13.13".into(),
                    freefall_ready: true,
                    detail: "ready".into(),
                })
            }
            fn check_microphone(&self) -> Result<Vec<String>, String> {
                Ok(vec![])
            }
            fn check_tts(&self) -> Result<Vec<String>, String> {
                Ok(vec![])
            }
            fn test_ai_connection(&self, _cfg: &AiProviderConfig) -> Result<String, String> {
                Ok("ok".into())
            }
            fn test_mcp_config(&self, _path: &Path, _creds: &[&ApiKey]) -> Result<Vec<McpProbeReport>, String> {
                Ok(vec![])
            }
        }

        let dir = std::env::temp_dir().join(format!("freefall_perf06_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cfg_path = dir.join("setup_profile.json");
        let args = parse_setup_args(&s(&[
            "setup",
            "--non-interactive",
            "--config-path",
            cfg_path.to_str().unwrap(),
        ]))
        .unwrap();
        let env = CountingPyEnv {
            calls: AtomicUsize::new(0),
        };
        let mut store = CountingCredStore::new();
        let mut reader = Cursor::new(Vec::<u8>::new());
        let mut out = Vec::new();
        let mut err_out = Vec::new();
        let code = run_setup_with_ops(
            &args,
            &env,
            &mut store,
            false,
            &mut reader,
            &mut out,
            &mut err_out,
        );
        assert_eq!(code, 0);
        assert_eq!(
            env.calls.load(Ordering::SeqCst),
            1,
            "non-interactive check must reuse initial python probe when override matches"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
