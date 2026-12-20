//! The WebSocket to the brain, and an in-memory pair for tests.
//!
//! The skeleton speaks plain `ws://` to a brain on this machine only
//! (127.0.0.1, ::1 or localhost). A remote brain over `wss://` is a later,
//! opt-in step.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tungstenite::client::IntoClientRequest;
use tungstenite::http::{HeaderName, HeaderValue};
use tungstenite::{Message, WebSocket};

use crate::protocol::SESSION_PATH;

static NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq)]
pub enum Incoming {
    Text(String),
    Binary(Vec<u8>),
    Closed,
}

pub trait Transport {
    /// Whether this transport sends encoded video frames and JSON events over the wire.
    /// Local transports skip JPEG compression and wire event serialization.
    fn requires_media_frames(&self) -> bool {
        true
    }
    fn send_text(&mut self, text: String) -> Result<(), String>;
    fn send_binary(&mut self, bytes: Vec<u8>) -> Result<(), String>;
    /// None when nothing arrived within `timeout`.
    fn recv(&mut self, timeout: Duration) -> Result<Option<Incoming>, String>;
}

/// Parse `ws://HOST:PORT/v1/session` and refuse anything that is not loopback.
pub fn loopback_addr(url: &str) -> Result<SocketAddr, String> {
    let rest = url
        .strip_prefix("ws://")
        .ok_or("only ws:// to a local brain is supported")?;
    let (authority, path) = rest
        .split_once('/')
        .map(|(a, p)| (a, format!("/{p}")))
        .unwrap_or((rest, String::new()));
    if path != SESSION_PATH {
        return Err(format!("brain URL must end in {SESSION_PATH}"));
    }
    if authority.contains('@') {
        return Err("no credentials in the brain URL".into());
    }
    let addrs: Vec<SocketAddr> = authority
        .to_socket_addrs()
        .map_err(|e| format!("bad brain address: {e}"))?
        .collect();
    let addr = addrs.first().copied().ok_or("bad brain address")?;
    if !addrs.iter().all(|a| a.ip().is_loopback()) {
        return Err("the brain must be on this machine (loopback)".into());
    }
    Ok(addr)
}

pub fn url_port(url: &str) -> Result<u16, String> {
    let rest = url
        .strip_prefix("ws://")
        .ok_or("only ws:// to a local brain is supported")?;
    let authority = rest.split_once('/').map(|(a, _)| a).unwrap_or(rest);
    let port_str = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split_once("]:").map(|(_, p)| p)
    } else {
        authority.rsplit_once(':').map(|(_, p)| p)
    };
    match port_str {
        Some(p) => p.parse::<u16>().map_err(|_| "bad brain port".into()),
        None => Ok(8765),
    }
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

/// Resolve the per-launch WebSocket session token from `FREEFALL_SESSION_TOKEN`
/// or `~/.freefall/session-<port>.json`. Never falls back to unauthenticated.
pub fn resolve_session_token(url: &str) -> Result<String, String> {
    if let Ok(tok) = std::env::var("FREEFALL_SESSION_TOKEN")
        && !tok.trim().is_empty()
    {
        return Ok(tok.trim().to_string());
    }
    let port = url_port(url)?;
    let home = home_dir().ok_or("cannot locate home directory for ~/.freefall session token")?;
    let path = home.join(".freefall").join(format!("session-{port}.json"));
    let raw = std::fs::read_to_string(&path)
        .map_err(|_| format!("missing session token file {} (start the brain first)", path.display()))?;
    let v: serde_json::Value =
        serde_json::from_str(&raw).map_err(|_| format!("malformed session token file {}", path.display()))?;
    let tok = v
        .get("token")
        .and_then(|t| t.as_str())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| format!("missing token field in {}", path.display()))?;
    Ok(tok.to_string())
}

fn fresh_nonce() -> String {
    let seq = NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let a = RandomState::new().build_hasher().finish();
    let b = RandomState::new().build_hasher().finish();
    let pid = u64::from(std::process::id());
    format!("{pid:08x}{seq:08x}{a:016x}{b:016x}")
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct WsTransport {
    ws: WebSocket<TcpStream>,
}

impl WsTransport {
    pub fn connect(url: &str, timeout: Duration) -> Result<Self, String> {
        let token = resolve_session_token(url)?;
        Self::connect_with_token(url, &token, timeout)
    }

    pub fn connect_with_token(url: &str, token: &str, timeout: Duration) -> Result<Self, String> {
        if token.trim().is_empty() {
            return Err("empty session token".into());
        }
        let addr = loopback_addr(url)?;
        let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("cannot reach the brain: {e}"))?;
        stream.set_nodelay(true).ok();
        stream.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
        let mut req = url
            .into_client_request()
            .map_err(|e| format!("bad brain request: {e}"))?;
        let auth = HeaderValue::from_str(&format!("Bearer {}", token.trim()))
            .map_err(|e| format!("invalid token header: {e}"))?;
        let ts = HeaderValue::from_str(&unix_timestamp().to_string())
            .map_err(|e| format!("invalid timestamp header: {e}"))?;
        let nonce = HeaderValue::from_str(&fresh_nonce())
            .map_err(|e| format!("invalid nonce header: {e}"))?;
        req.headers_mut().insert(HeaderName::from_static("authorization"), auth);
        req.headers_mut().insert(HeaderName::from_static("x-freefall-timestamp"), ts);
        req.headers_mut().insert(HeaderName::from_static("x-freefall-nonce"), nonce);
        let (ws, _resp) = tungstenite::client::client(req, stream).map_err(|e| format!("handshake failed: {e}"))?;
        Ok(WsTransport { ws })
    }
}

impl Transport for WsTransport {
    fn send_text(&mut self, text: String) -> Result<(), String> {
        self.ws.send(Message::text(text)).map_err(|e| e.to_string())
    }
    fn send_binary(&mut self, bytes: Vec<u8>) -> Result<(), String> {
        self.ws.send(Message::binary(bytes)).map_err(|e| e.to_string())
    }
    fn recv(&mut self, timeout: Duration) -> Result<Option<Incoming>, String> {
        self.ws
            .get_mut()
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))
            .map_err(|e| e.to_string())?;
        loop {
            return match self.ws.read() {
                Ok(Message::Text(t)) => Ok(Some(Incoming::Text(t.as_str().to_string()))),
                Ok(Message::Binary(b)) => Ok(Some(Incoming::Binary(b.to_vec()))),
                Ok(Message::Close(_)) => Ok(Some(Incoming::Closed)),
                Ok(_) => continue, // ping/pong: tungstenite answers on the next write
                Err(tungstenite::Error::Io(e)) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    Ok(None)
                }
                Err(tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed) => {
                    Ok(Some(Incoming::Closed))
                }
                Err(e) => Err(e.to_string()),
            };
        }
    }
}

/// One end of an in-memory connection.
pub struct MemTransport {
    tx: Sender<Incoming>,
    rx: Receiver<Incoming>,
}

/// (client end, brain end).
pub fn mem_pair() -> (MemTransport, MemTransport) {
    let (a_tx, a_rx) = channel();
    let (b_tx, b_rx) = channel();
    (MemTransport { tx: a_tx, rx: b_rx }, MemTransport { tx: b_tx, rx: a_rx })
}

impl Transport for MemTransport {
    fn send_text(&mut self, text: String) -> Result<(), String> {
        self.tx.send(Incoming::Text(text)).map_err(|_| "peer gone".into())
    }
    fn send_binary(&mut self, bytes: Vec<u8>) -> Result<(), String> {
        self.tx.send(Incoming::Binary(bytes)).map_err(|_| "peer gone".into())
    }
    fn recv(&mut self, timeout: Duration) -> Result<Option<Incoming>, String> {
        match self.rx.recv_timeout(timeout) {
            Ok(m) => Ok(Some(m)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Ok(Some(Incoming::Closed)),
        }
    }
}

/// Zero-queue local transport for standalone Windows/desktop Agent sessions
/// that run Stage 5/6 execution without a remote WebSocket brain server.
/// Outbound frames/events are validated by `Client` and immediately discarded
/// so repeated captures never accumulate unbounded buffers in memory.
#[derive(Debug, Default)]
pub struct LocalTransport {
    closed: bool,
    frames_dropped: u64,
    messages_dropped: u64,
}

impl LocalTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn close(&mut self) {
        self.closed = true;
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn frames_dropped(&self) -> u64 {
        self.frames_dropped
    }

    pub fn messages_dropped(&self) -> u64 {
        self.messages_dropped
    }
}

impl Transport for LocalTransport {
    fn requires_media_frames(&self) -> bool {
        false
    }

    fn send_text(&mut self, _text: String) -> Result<(), String> {
        if self.closed {
            return Err("local transport closed".into());
        }
        self.messages_dropped += 1;
        Ok(())
    }

    fn send_binary(&mut self, _bytes: Vec<u8>) -> Result<(), String> {
        if self.closed {
            return Err("local transport closed".into());
        }
        self.frames_dropped += 1;
        Ok(())
    }

    fn recv(&mut self, _timeout: Duration) -> Result<Option<Incoming>, String> {
        if self.closed {
            Ok(Some(Incoming::Closed))
        } else {
            Ok(None)
        }
    }
}

fn validate_python_file(raw: &str, source: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(format!("{source} Python path is empty or contains invalid characters"));
    }
    let candidate = PathBuf::from(trimmed);
    let meta = std::fs::metadata(&candidate)
        .map_err(|_| format!("{source} Python executable not found: {}", candidate.display()))?;
    if !meta.is_file() {
        return Err(format!("{source} Python path is not a file: {}", candidate.display()));
    }
    Ok(candidate)
}

#[cfg(windows)]
fn bundled_python_candidates(exe_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(parent) = exe_dir.parent() {
        out.push(parent.join("brain").join("python").join("python.exe"));
    }
    out.push(exe_dir.join("brain").join("python").join("python.exe"));
    out
}

#[cfg(not(windows))]
fn bundled_python_candidates(exe_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(parent) = exe_dir.parent() {
        out.push(parent.join("brain").join("python").join("bin").join("python3"));
        out.push(parent.join("brain").join("python").join("python3"));
    }
    out.push(exe_dir.join("brain").join("python").join("bin").join("python3"));
    out
}

fn venv_python_in_ancestors(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    for _ in 0..6 {
        let dir = cur?;
        #[cfg(windows)]
        let candidate = dir.join(".venv").join("Scripts").join("python.exe");
        #[cfg(not(windows))]
        let candidate = dir.join(".venv").join("bin").join("python");
        if candidate.is_file() {
            return Some(candidate);
        }
        cur = dir.parent();
    }
    None
}

/// Resolve Python interpreter path deterministically without scanning arbitrary
/// system PATH directories, falling back strictly in approved priority order:
/// 1. Explicit `--python` path (`python_bin`) — fail closed if invalid
/// 2. `FREEFALL_PYTHON` env var — fail closed if invalid
/// 3. Bundled sibling MSI Python (`..\brain\python\python.exe`)
/// 4. Workspace `.venv` Python relative to current directory or executable
pub fn resolve_python_with_roots(
    explicit: Option<&str>,
    env_python: Option<&str>,
    exe_path: Option<&Path>,
    cwd: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(raw) = explicit {
        return validate_python_file(raw, "--python");
    }
    if let Some(raw) = env_python
        && !raw.trim().is_empty()
    {
        return validate_python_file(raw, "FREEFALL_PYTHON");
    }
    if let Some(exe) = exe_path
        && let Some(exe_dir) = exe.parent()
    {
        for candidate in bundled_python_candidates(exe_dir) {
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    if let Some(dir) = cwd
        && let Some(found) = venv_python_in_ancestors(dir)
    {
        return Ok(found);
    }
    if let Some(exe) = exe_path
        && let Some(exe_dir) = exe.parent()
        && let Some(found) = venv_python_in_ancestors(exe_dir)
    {
        return Ok(found);
    }
    Err(
        "no usable Python interpreter found (set --python PATH, FREEFALL_PYTHON, bundled brain\\python\\python.exe, or workspace .venv)"
            .into(),
    )
}

/// Resolve Python executable using explicit config, `FREEFALL_PYTHON`,
/// sibling MSI layout, or workspace `.venv`.
pub fn resolve_python_executable(explicit: Option<&str>) -> Result<PathBuf, String> {
    let env_val = std::env::var("FREEFALL_PYTHON").ok();
    let exe = std::env::current_exe().ok();
    let cwd = std::env::current_dir().ok();
    resolve_python_with_roots(explicit, env_val.as_deref(), exe.as_deref(), cwd.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_brains() {
        assert!(loopback_addr("ws://127.0.0.1:8765/v1/session").is_ok());
        assert!(loopback_addr("ws://[::1]:8765/v1/session").is_ok());
        assert!(loopback_addr("ws://10.0.0.2:8765/v1/session").is_err());
        assert!(loopback_addr("ws://8.8.8.8:80/v1/session").is_err());
        assert!(loopback_addr("wss://127.0.0.1:8765/v1/session").is_err());
        assert!(loopback_addr("ws://127.0.0.1:8765/other").is_err());
        let with_credentials = format!("ws://user{}127.0.0.1:8765/v1/session", '@');
        assert!(loopback_addr(&with_credentials).is_err());
    }

    #[test]
    fn parses_port_and_generates_distinct_nonces() {
        assert_eq!(url_port("ws://127.0.0.1:8765/v1/session").unwrap(), 8765);
        assert_eq!(url_port("ws://[::1]:9123/v1/session").unwrap(), 9123);
        assert_eq!(url_port("ws://localhost/v1/session").unwrap(), 8765);
        let n1 = fresh_nonce();
        let n2 = fresh_nonce();
        assert_ne!(n1, n2);
        assert!(n1.len() >= 16 && n1.is_ascii());
    }

    #[test]
    fn refuses_connect_without_session_token() {
        let err = WsTransport::connect_with_token("ws://127.0.0.1:8765/v1/session", "", Duration::from_secs(1))
            .err()
            .unwrap();
        assert!(err.contains("empty session token"), "{err}");
    }

    #[test]
    fn local_transport_drops_without_queueing_and_respects_close() {
        let mut t = LocalTransport::new();
        assert!(!t.is_closed());
        assert_eq!(t.recv(Duration::from_millis(5)).unwrap(), None);
        t.send_text("{\"type\":\"frame.meta\"}".into()).unwrap();
        t.send_binary(vec![0u8; 4096]).unwrap();
        assert_eq!(t.messages_dropped(), 1);
        assert_eq!(t.frames_dropped(), 1);

        t.close();
        assert!(t.is_closed());
        assert_eq!(t.recv(Duration::from_millis(5)).unwrap(), Some(Incoming::Closed));
        assert!(t.send_text("x".into()).is_err());
        assert!(t.send_binary(vec![1]).is_err());
    }

    #[test]
    fn python_resolution_follows_priority_and_fails_closed() {
        let root = std::env::temp_dir().join(format!("freefall-py-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bin_dir = root.join("install").join("bin");
        let msi_dir = root.join("install").join("brain").join("python");
        let venv_dir = root.join("workspace").join(".venv").join(if cfg!(windows) { "Scripts" } else { "bin" });
        let work_sub = root.join("workspace").join("clients");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&msi_dir).unwrap();
        std::fs::create_dir_all(&venv_dir).unwrap();
        std::fs::create_dir_all(&work_sub).unwrap();

        let py_explicit = root.join("explicit_python.exe");
        let py_env = root.join("env_python.exe");
        let py_msi = msi_dir.join(if cfg!(windows) { "python.exe" } else { "python3" });
        let py_venv = venv_dir.join(if cfg!(windows) { "python.exe" } else { "python" });
        for p in [&py_explicit, &py_env, &py_msi, &py_venv] {
            std::fs::write(p, b"stub").unwrap();
        }
        let fake_exe = bin_dir.join("freefall-windows.exe");
        std::fs::write(&fake_exe, b"exe").unwrap();

        // 1. Explicit overrides everything.
        assert_eq!(
            resolve_python_with_roots(
                Some(py_explicit.to_str().unwrap()),
                Some(py_env.to_str().unwrap()),
                Some(&fake_exe),
                Some(&work_sub),
            )
            .unwrap(),
            py_explicit
        );
        // 2. Invalid explicit fails closed instead of falling back.
        let bad_exp = root.join("missing_explicit.exe");
        assert!(
            resolve_python_with_roots(
                Some(bad_exp.to_str().unwrap()),
                Some(py_env.to_str().unwrap()),
                Some(&fake_exe),
                Some(&work_sub),
            )
            .is_err()
        );
        // 3. FREEFALL_PYTHON beats MSI and .venv, and invalid FREEFALL_PYTHON fails closed.
        assert_eq!(
            resolve_python_with_roots(None, Some(py_env.to_str().unwrap()), Some(&fake_exe), Some(&work_sub))
                .unwrap(),
            py_env
        );
        let bad_env = root.join("missing_env.exe");
        assert!(
            resolve_python_with_roots(None, Some(bad_env.to_str().unwrap()), Some(&fake_exe), Some(&work_sub))
                .is_err()
        );
        // 4. Sibling MSI python beats workspace .venv.
        assert_eq!(
            resolve_python_with_roots(None, Some("   "), Some(&fake_exe), Some(&work_sub)).unwrap(),
            py_msi
        );
        // 5. Workspace .venv resolves when bundled MSI python is absent.
        std::fs::remove_file(&py_msi).unwrap();
        assert_eq!(
            resolve_python_with_roots(None, None, Some(&fake_exe), Some(&work_sub)).unwrap(),
            py_venv
        );
        // 6. None found fails cleanly.
        let empty_dir = root.join("isolated");
        std::fs::create_dir_all(&empty_dir).unwrap();
        let no_exe = empty_dir.join("app.exe");
        assert!(resolve_python_with_roots(None, None, Some(&no_exe), Some(&empty_dir)).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }
}
