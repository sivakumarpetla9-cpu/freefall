//! Safe Windows application launcher (no shell invocation).

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use freefall_client_core::privacy::TargetBinding;
use freefall_client_core::protocol::Mode;

use super::probe;
use crate::launcher;
use crate::winlist;

const LAUNCH_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_STEP: Duration = Duration::from_millis(50);
const FOCUS_TIMEOUT: Duration = Duration::from_millis(300);
const FOCUS_POLL_STEP: Duration = Duration::from_millis(25);

fn trusted_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        dirs.push(dir.to_path_buf());
        // Cargo test runners live in target\debug\deps while built binaries sit in target\debug.
        if dir.file_name().and_then(|n| n.to_str()) == Some("deps")
            && let Some(parent) = dir.parent()
        {
            dirs.push(parent.to_path_buf());
        }
    }
    if let Some(sys_root) = std::env::var_os("SystemRoot").map(PathBuf::from) {
        dirs.push(sys_root.join("System32"));
        dirs.push(sys_root.clone());
        dirs.push(sys_root.join("SysWOW64"));
    }
    for env in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(p) = std::env::var_os(env).map(PathBuf::from) {
            dirs.push(p);
        }
    }
    dirs
}

fn find_matching_window(child_pid: Option<u32>, stem: &str) -> Option<(isize, u32, bool)> {
    for (hwnd, info) in probe::windows() {
        let pid = info.owner.pid;
        let matches_child = child_pid.is_some_and(|cp| cp == pid);
        let matches_exe = probe::image_path(pid).is_some_and(|p| winlist::exe_matches(&p, stem));
        if (matches_child || matches_exe) && !probe::raw_is_cloaked(hwnd) {
            return Some((hwnd, pid, info.on_screen));
        }
    }
    None
}

struct FocusProbe<V, A, F, P, S> {
    is_valid: V,
    activate: A,
    foreground: F,
    pid_of: P,
    sleep: S,
}

fn focus_window_with<V, A, F, P, S>(
    hwnd: isize,
    pid: u32,
    max_polls: usize,
    probe: &mut FocusProbe<V, A, F, P, S>,
) -> Result<(), String>
where
    V: FnMut(isize) -> bool,
    A: FnMut(isize) -> bool,
    F: FnMut() -> isize,
    P: FnMut(isize) -> u32,
    S: FnMut(Duration),
{
    if !(probe.is_valid)(hwnd) {
        return Err("no_target_window: target window is no longer valid".into());
    }
    let activated = (probe.activate)(hwnd);
    let matches = |fg: isize, pid_of: &mut P| fg == hwnd || (fg != 0 && pid_of(fg) == pid);
    if matches((probe.foreground)(), &mut probe.pid_of) {
        return Ok(());
    }
    if !activated {
        if !(probe.is_valid)(hwnd) {
            return Err("no_target_window: target window is no longer valid".into());
        }
        return Err("off_target_window: Windows denied foreground activation".into());
    }
    for _ in 0..max_polls {
        (probe.sleep)(FOCUS_POLL_STEP);
        if !(probe.is_valid)(hwnd) {
            return Err("no_target_window: target window is no longer valid".into());
        }
        if matches((probe.foreground)(), &mut probe.pid_of) {
            return Ok(());
        }
    }
    if !(probe.is_valid)(hwnd) {
        return Err("no_target_window: target window is no longer valid".into());
    }
    Err("off_target_window: timed out waiting for target foreground focus".into())
}

fn focus_window_verified(hwnd: isize, pid: u32) -> Result<(), String> {
    let max_polls = (FOCUS_TIMEOUT.as_millis() / FOCUS_POLL_STEP.as_millis()) as usize;
    let mut fp = FocusProbe {
        is_valid: probe::is_valid_window,
        activate: probe::activate_window,
        foreground: probe::foreground_hwnd,
        pid_of: |fg| probe::pid_of(probe::hwnd(fg)),
        sleep: std::thread::sleep,
    };
    focus_window_with(hwnd, pid, max_polls, &mut fp)
}

fn apply_focus_policy(mode: Mode, focused: Result<(), String>) -> Result<&'static str, String> {
    match (mode, focused) {
        (_, Ok(())) => Ok("pid-events"),
        // Drive mode requires verified foreground focus before reporting readiness.
        (Mode::Drive, Err(e)) => Err(e),
        // Background mode uses PostMessageW and can target occluded windows,
        // but must still fail closed if the target window disappeared.
        (_, Err(e)) if e.starts_with("no_target_window") => Err(e),
        (_, Err(_)) => Ok("pid-events"),
    }
}

fn finish_open(hwnd: isize, pid: u32, mode: Mode) -> Result<&'static str, String> {
    apply_focus_policy(mode, focus_window_verified(hwnd, pid))
}

/// Safely open or activate an application by validated name.
pub fn open_app(name: &str, mode: Mode, target: Option<TargetBinding>) -> Result<&'static str, String> {
    let stem = launcher::validate_app_name(name)?;
    let exe = launcher::canonical_exe_name(&stem);

    // Private mode stays bound to its single TargetBinding; activate existing window only.
    if let Some(bound) = target {
        if probe::start_time(bound.pid) != Some(bound.start_time) {
            return Err("no_target_app".into());
        }
        let windows = probe::windows();
        let existing = windows
            .iter()
            .find(|(_, w)| w.owner == bound && w.on_screen)
            .or_else(|| windows.iter().find(|(_, w)| w.owner == bound));
        let Some((hwnd, _)) = existing else {
            return Err(format!("open_not_found: no window of {name}"));
        };
        return finish_open(*hwnd, bound.pid, mode);
    }

    // Reuse an already running instance when a window is present.
    if let Some((hwnd, pid, _)) = find_matching_window(None, &stem) {
        return finish_open(hwnd, pid, mode);
    }

    let dirs = trusted_search_dirs();
    let exe_path = launcher::find_executable(&exe, &dirs).ok_or_else(|| format!("open_not_found: {name}"))?;
    let mut cmd = Command::new(&exe_path);
    freefall_client_core::mcp_client::apply_isolated_env(&mut cmd, &[]);
    if let Some(parent) = exe_path.parent() {
        cmd.current_dir(parent);
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("open_not_found: cannot launch {exe}: {e}"))?;
    let child_pid = child.id();
    let deadline = Instant::now() + LAUNCH_TIMEOUT;
    let mut stub_exited_at: Option<Instant> = None;

    while Instant::now() < deadline {
        if let Some((hwnd, pid, on_screen)) = find_matching_window(Some(child_pid), &stem) {
            if !on_screen {
                let _ = probe::activate_window(hwnd);
            }
            if probe::is_valid_window(hwnd) && !probe::is_iconic_window(hwnd) {
                return finish_open(hwnd, pid, mode);
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let first = *stub_exited_at.get_or_insert_with(Instant::now);
                // Non-zero exit fails fast; status 0 waits briefly in case a launcher
                // handed off to a packaged child process (e.g. calc.exe).
                if !status.success() || first.elapsed() > Duration::from_millis(800) {
                    return Err(format!("open_not_found: {exe} exited before opening a window"));
                }
            }
            Ok(None) => {}
            Err(_) => break,
        }
        std::thread::sleep(POLL_STEP);
    }

    if let Ok(None) = child.try_wait() {
        let _ = child.kill();
        let _ = child.wait();
    }
    Err(format!("open_not_found: timed out waiting for {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn focus_succeeds_when_target_hwnd_is_foreground() {
        let mut fp = FocusProbe {
            is_valid: |_| true,
            activate: |_| true,
            foreground: || 10,
            pid_of: |_| 999,
            sleep: |_| {},
        };
        let res = focus_window_with(10, 100, 3, &mut fp);
        assert_eq!(res, Ok(()));
    }

    #[test]
    fn focus_succeeds_when_same_pid_becomes_foreground_after_poll() {
        let mut polls = 0;
        let mut fp = FocusProbe {
            is_valid: |_| true,
            activate: |_| true,
            foreground: || {
                polls += 1;
                if polls >= 3 { 20 } else { 99 }
            },
            pid_of: |fg| if fg == 20 { 100 } else { 999 },
            sleep: |_| {},
        };
        let res = focus_window_with(10, 100, 4, &mut fp);
        assert_eq!(res, Ok(()));
        assert_eq!(polls, 3);
    }

    #[test]
    fn focus_fails_on_invalid_hwnd() {
        let mut activated = false;
        let mut fp = FocusProbe {
            is_valid: |_| false,
            activate: |_| {
                activated = true;
                true
            },
            foreground: || 10,
            pid_of: |_| 100,
            sleep: |_| {},
        };
        let res = focus_window_with(10, 100, 3, &mut fp);
        assert!(!activated);
        assert!(res.unwrap_err().contains("no_target_window"));
    }

    #[test]
    fn sec_m1_launch_env_strips_provider_and_session_secrets() {
        let mut cmd = Command::new("notepad.exe");
        freefall_client_core::mcp_client::apply_isolated_env(&mut cmd, &[]);
        let envs: Vec<(String, String)> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_string_lossy().into_owned(), v?.to_string_lossy().into_owned())))
            .collect();
        for forbidden in [
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "FREEFALL_SESSION_TOKEN",
            "HTTP_PROXY",
            "HTTPS_PROXY",
        ] {
            assert!(
                !envs.iter().any(|(k, _)| k.eq_ignore_ascii_case(forbidden)),
                "open_app child Command retained forbidden env var {forbidden}"
            );
        }
        assert!(envs.iter().any(|(k, _)| k.eq_ignore_ascii_case("SystemRoot") || k.eq_ignore_ascii_case("PATH")));
    }

    #[test]
    fn sec_m3_trusted_dirs_exclude_user_writable_programs_and_resolve_system_apps() {
        let dirs = trusted_search_dirs();
        if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            let user_programs = local.join("Programs");
            assert!(
                !dirs.iter().any(|d| d.eq(&user_programs)),
                "user-writable %LOCALAPPDATA%\\Programs must not be in trusted_search_dirs: {dirs:?}"
            );
        }
        let notepad = launcher::find_executable("notepad.exe", &dirs)
            .expect("notepad.exe should resolve from System32 / SystemRoot");
        let low = notepad.to_string_lossy().to_ascii_lowercase();
        assert!(low.contains("\\windows\\"), "unexpected notepad path {notepad:?}");
        assert!(launcher::find_executable("cmd.exe", &dirs).is_none());
        assert!(launcher::find_executable("missing-app-sec-m3.exe", &dirs).is_none());
    }

    #[test]
    fn focus_fails_explicitly_when_windows_denies_activation() {
        let mut sleeps = 0;
        let mut fp = FocusProbe {
            is_valid: |_| true,
            activate: |_| false,
            foreground: || 99,
            pid_of: |_| 999,
            sleep: |_| sleeps += 1,
        };
        let res = focus_window_with(10, 100, 5, &mut fp);
        assert_eq!(sleeps, 0);
        assert!(res.unwrap_err().contains("off_target_window"));
    }

    #[test]
    fn focus_fails_on_timeout_when_other_app_stays_in_front() {
        let mut sleeps = 0;
        let mut fp = FocusProbe {
            is_valid: |_| true,
            activate: |_| true,
            foreground: || 99,
            pid_of: |_| 999,
            sleep: |_| sleeps += 1,
        };
        let res = focus_window_with(10, 100, 3, &mut fp);
        assert_eq!(sleeps, 3);
        assert!(res.unwrap_err().contains("timed out"));
    }

    #[test]
    fn focus_fails_when_target_window_vanishes_during_poll() {
        let mut checks = 0;
        let mut fp = FocusProbe {
            is_valid: |_| {
                checks += 1;
                checks == 1
            },
            activate: |_| true,
            foreground: || 99,
            pid_of: |_| 999,
            sleep: |_| {},
        };
        let res = focus_window_with(10, 100, 3, &mut fp);
        assert!(res.unwrap_err().contains("no_target_window"));
    }

    #[test]
    fn focus_policy_fails_drive_on_denied_focus_and_background_on_vanished_window() {
        let denied = "off_target_window: Windows denied foreground activation".to_string();
        let vanished = "no_target_window: target window is no longer valid".to_string();
        assert_eq!(apply_focus_policy(Mode::Drive, Ok(())), Ok("pid-events"));
        assert!(apply_focus_policy(Mode::Drive, Err(denied.clone())).is_err());
        assert_eq!(apply_focus_policy(Mode::Background, Err(denied)), Ok("pid-events"));
        assert!(apply_focus_policy(Mode::Background, Err(vanished)).is_err());
    }
}
