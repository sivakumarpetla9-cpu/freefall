//! Input. Background mode: window messages posted to the bound target only
//! (the window under the point, or the target's focused window), checked
//! against the target's pid and start time; the pointer never moves.
//! Drive mode: SendInput records tagged with EVENT_TAG in dwExtraInfo,
//! refused while the user holds a modifier (keys the agent holds aside), kept
//! on the target's window in Private mode; what the agent holds is tracked
//! and released (`keys::drive`, `Input::release_all`).

use std::time::Duration;

use freefall_client_core::backend::Input;
use freefall_client_core::lines::Button;
use freefall_client_core::plan::{Held, PlannedEvent};
use freefall_client_core::privacy::TargetBinding;
use freefall_client_core::protocol::Mode;
use windows::Win32::Foundation::{HWND, LPARAM, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::ScreenToClient;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, GetKeyboardLayout, HKL, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS,
    KEYBDINPUT, MAPVK_VK_TO_VSC, MOUSE_EVENT_FLAGS, MOUSEINPUT, MapVirtualKeyW, SendInput, VIRTUAL_KEY, VkKeyScanExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CWP_SKIPDISABLED, CWP_SKIPINVISIBLE, CWP_SKIPTRANSPARENT, ChildWindowFromPointEx, GUITHREADINFO, GetCursorPos,
    GetForegroundWindow, GetGUIThreadInfo, GetSystemMetrics, GetWindowThreadProcessId, PostMessageW,
    SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, WindowFromPoint,
};

use super::probe;
use crate::background::{self, Msg};
use crate::keys::{self, EXTRA_INFO, Record};
use crate::winlist;

/// Holds what the agent holds down in drive mode and background mode, so the
/// modifier guard skips drive holds and `release_all` / `let_go` / `Drop` let
/// go of keys and buttons in both modes.
#[derive(Default)]
pub struct WinInput {
    held: Held,
    bg_keys: Vec<(isize, u16, String)>,
    bg_buttons: Vec<(isize, Button, f64, f64)>,
    bg_target: Option<TargetBinding>,
}

impl Drop for WinInput {
    fn drop(&mut self) {
        let _ = self.release_all();
    }
}

fn button_for_down(msg: u32) -> Option<Button> {
    match msg {
        background::WM_LBUTTONDOWN => Some(Button::Left),
        background::WM_RBUTTONDOWN => Some(Button::Right),
        background::WM_MBUTTONDOWN => Some(Button::Middle),
        _ => None,
    }
}

fn button_for_up(msg: u32) -> Option<(Button, u32)> {
    match msg {
        background::WM_LBUTTONUP => Some((Button::Left, background::WM_LBUTTONUP)),
        background::WM_RBUTTONUP => Some((Button::Right, background::WM_RBUTTONUP)),
        background::WM_MBUTTONUP => Some((Button::Middle, background::WM_MBUTTONUP)),
        _ => None,
    }
}

fn button_up_msg(btn: Button) -> u32 {
    match btn {
        Button::Left => background::WM_LBUTTONUP,
        Button::Right => background::WM_RBUTTONUP,
        Button::Middle => background::WM_MBUTTONUP,
    }
}

fn button_label(btn: Button) -> String {
    match btn {
        Button::Left => "mouse".into(),
        Button::Right => "right mouse".into(),
        Button::Middle => "middle mouse".into(),
    }
}

fn vk_label(vk: u16) -> String {
    format!("vk:0x{vk:02x}")
}

fn err(what: &'static str) -> impl Fn(windows::core::Error) -> String {
    move |e| format!("input: {what}: {e}")
}

/// The window is the bound instance's (same pid, same start time).
fn owned_by(h: HWND, target: TargetBinding) -> bool {
    !h.0.is_null() && probe::pid_of(h) == target.pid && probe::start_time(target.pid) == Some(target.start_time)
}

/// Resolve a `target`-owned window (or child control) at `screen` for Background
/// `PostMessageW` delivery. Checks unobstructed `WindowFromPoint` first, then
/// hit-tests only `target`'s own on-screen windows so background windows covered
/// by the user's foreground app still receive targeted messages safely.
fn target_window_at(target: TargetBinding, screen: POINT) -> Option<HWND> {
    // SAFETY: plain read; handle checked with owned_by before returning.
    let direct = unsafe { WindowFromPoint(screen) };
    if owned_by(direct, target) && !probe::is_iconic_window(direct.0 as isize) {
        return Some(direct);
    }
    let windows = probe::windows();
    let x = screen.x as f64;
    let y = screen.y as f64;
    for (raw, rect) in winlist::paint_order(&windows, target).into_iter().rev() {
        let [rx, ry, rw, rh] = rect;
        if x < rx || y < ry || x >= rx + rw || y >= ry + rh {
            continue;
        }
        let mut cur = probe::hwnd(probe::owner_of(probe::hwnd(raw)).1);
        for _ in 0..16 {
            let mut pt = screen;
            // SAFETY: valid owned HWND checked below.
            if !unsafe { ScreenToClient(cur, &mut pt) }.as_bool() {
                break;
            }
            // SAFETY: read-only child lookup within target's own window hierarchy.
            let child =
                unsafe { ChildWindowFromPointEx(cur, pt, CWP_SKIPINVISIBLE | CWP_SKIPDISABLED | CWP_SKIPTRANSPARENT) };
            if child.0.is_null() || child == cur || !owned_by(child, target) {
                break;
            }
            cur = child;
        }
        if owned_by(cur, target) && !probe::is_iconic_window(cur.0 as isize) {
            return Some(cur);
        }
    }
    None
}

/// The target's control that takes keys: the thread's focus window; when
/// that is null (the app is in the background, so Windows reports no
/// focus), the caret's window, then the thread's active window, then the
/// topmost window. Each candidate must belong to the target.
fn focus_window(target: TargetBinding) -> Result<HWND, String> {
    let windows = probe::windows();
    let top = winlist::paint_order(&windows, target)
        .last()
        .map(|(h, _)| probe::hwnd(*h))
        .ok_or("off_target_window")?;
    // A Store app's input thread is its CoreWindow's, not the frame host's.
    let top = probe::hwnd(probe::owner_of(top).1);
    // SAFETY: plain queries on a window of the target.
    unsafe {
        let thread = GetWindowThreadProcessId(top, None);
        let mut gui = GUITHREADINFO {
            cbSize: size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        let candidates = if GetGUIThreadInfo(thread, &mut gui).is_ok() {
            [gui.hwndFocus, gui.hwndCaret, gui.hwndActive].map(|h| h.0 as isize)
        } else {
            [0; 3]
        };
        let h = probe::hwnd(winlist::first_window(&candidates, top.0 as isize));
        if !owned_by(h, target) {
            return Err("off_target_window".into());
        }
        Ok(h)
    }
}

fn post(h: HWND, msg: u32, wparam: usize, lparam: isize) -> Result<(), String> {
    // SAFETY: PostMessageW copies the values; the window was checked to be the target's.
    unsafe { PostMessageW(Some(h), msg, WPARAM(wparam), LPARAM(lparam)) }.map_err(err("post"))
}

impl WinInput {
    fn background_events(&mut self, events: &[PlannedEvent], target: TargetBinding) -> Result<&'static str, String> {
        let msgs = background::messages(events)?;
        self.bg_target = Some(target);
        let mut focus: Option<HWND> = None;
        for m in msgs {
            let step = (|| -> Result<(), String> {
                match m {
                    Msg::Mouse { msg, x, y, wparam } => {
                        let screen = POINT {
                            x: x.floor() as i32,
                            y: y.floor() as i32,
                        };
                        let h = target_window_at(target, screen).ok_or("off_target_window")?;
                        let mut client = screen;
                        // SAFETY: valid window and out pointer; verify conversion succeeded.
                        if !unsafe { ScreenToClient(h, &mut client) }.as_bool() {
                            return Err("off_target_window".into());
                        }
                        post(h, msg, wparam, background::point_lparam(client.x, client.y))?;
                        let raw = h.0 as isize;
                        if let Some(btn) = button_for_down(msg)
                            && !self.bg_buttons.iter().any(|(_, b, _, _)| *b == btn)
                        {
                            self.bg_buttons.push((raw, btn, x, y));
                        } else if let Some((btn, _)) = button_for_up(msg) {
                            self.bg_buttons.retain(|(_, b, _, _)| *b != btn);
                        }
                    }
                    Msg::Wheel { msg, x, y, delta } => {
                        let screen = POINT {
                            x: x.floor() as i32,
                            y: y.floor() as i32,
                        };
                        let h = target_window_at(target, screen).ok_or("off_target_window")?;
                        post(
                            h,
                            msg,
                            ((delta as u16) as usize) << 16,
                            background::point_lparam(screen.x, screen.y),
                        )?;
                    }
                    Msg::Key { msg, vk } => {
                        let h = match focus {
                            Some(h) if owned_by(h, target) && !probe::is_iconic_window(h.0 as isize) => h,
                            _ => *focus.insert(focus_window(target)?),
                        };
                        // SAFETY: a pure mapping call.
                        let scan = unsafe { MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) };
                        let extended = keys::EXTENDED_VKS.contains(&vk);
                        post(h, msg, vk as usize, background::key_lparam(msg, scan, extended))?;
                        let raw = h.0 as isize;
                        if msg == background::WM_KEYDOWN {
                            if !self.bg_keys.iter().any(|(_, v, _)| *v == vk) {
                                self.bg_keys.push((raw, vk, vk_label(vk)));
                            }
                        } else if msg == background::WM_KEYUP {
                            self.bg_keys.retain(|(_, v, _)| *v != vk);
                        }
                    }
                    Msg::Char { unit } => {
                        let h = match focus {
                            Some(h) if owned_by(h, target) && !probe::is_iconic_window(h.0 as isize) => h,
                            _ => *focus.insert(focus_window(target)?),
                        };
                        post(h, background::WM_CHAR, unit as usize, 1)?;
                    }
                    Msg::Sleep { ms } => std::thread::sleep(Duration::from_millis(ms)),
                }
                Ok(())
            })();
            if let Err(e) = step {
                let _ = self.release_background(true);
                return Err(e);
            }
        }
        Ok("pid-events")
    }

    fn release_background(&mut self, _back: bool) -> Result<Vec<String>, String> {
        let mut keys = std::mem::take(&mut self.bg_keys);
        let mut buttons = std::mem::take(&mut self.bg_buttons);
        let target = self.bg_target;
        let mut released = Vec::new();
        let mut err = None;

        while let Some((raw, vk, label)) = keys.pop() {
            let h = probe::hwnd(raw);
            let allowed = probe::is_valid_window(raw) && target.is_none_or(|t| owned_by(h, t));
            if allowed {
                // SAFETY: pure virtual-key to scan-code lookup.
                let scan = unsafe { MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) };
                let extended = keys::EXTENDED_VKS.contains(&vk);
                if let Err(e) = post(
                    h,
                    background::WM_KEYUP,
                    vk as usize,
                    background::key_lparam(background::WM_KEYUP, scan, extended),
                ) {
                    err.get_or_insert(e);
                }
            }
            released.push(label);
        }

        while let Some((raw, btn, x, y)) = buttons.pop() {
            let h = probe::hwnd(raw);
            let allowed = probe::is_valid_window(raw) && target.is_none_or(|t| owned_by(h, t));
            if allowed {
                let mut client = POINT {
                    x: x.floor() as i32,
                    y: y.floor() as i32,
                };
                // SAFETY: valid window handle checked above.
                if unsafe { ScreenToClient(h, &mut client) }.as_bool()
                    && let Err(e) = post(h, button_up_msg(btn), 0, background::point_lparam(client.x, client.y))
                {
                    err.get_or_insert(e);
                }
            }
            released.push(button_label(btn));
        }

        if let Some(e) = err {
            return Err(e);
        }
        Ok(released)
    }
}

fn input(r: &Record) -> Option<INPUT> {
    Some(match *r {
        Record::Mouse { dx, dy, data, flags } => INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx,
                    dy,
                    mouseData: data as u32,
                    dwFlags: MOUSE_EVENT_FLAGS(flags),
                    time: 0,
                    dwExtraInfo: EXTRA_INFO,
                },
            },
        },
        Record::Key { vk, scan, flags } => {
            let w_scan = if scan == 0 && (flags & keys::KEYEVENTF_UNICODE == 0) {
                // SAFETY: pure virtual-key to scan-code lookup.
                unsafe { MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) as u16 }
            } else {
                scan
            };
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(vk),
                        wScan: w_scan,
                        dwFlags: KEYBD_EVENT_FLAGS(flags),
                        time: 0,
                        dwExtraInfo: EXTRA_INFO,
                    },
                },
            }
        }
        Record::Sleep { .. } => return None,
    })
}

/// One SendInput call; returns how many records Windows accepted.
fn send(records: &[Record]) -> usize {
    let inputs: Vec<INPUT> = records.iter().filter_map(input).collect();
    if inputs.is_empty() {
        return records.len();
    }
    // SAFETY: a slice of fully initialized INPUT records.
    unsafe { SendInput(&inputs, size_of::<INPUT>() as i32) as usize }
}

/// The virtual screen and the foreground thread's keyboard layout.
fn screen_and_layout() -> (keys::VirtualScreen, HKL) {
    // SAFETY: system metrics and the foreground thread's layout are plain reads.
    unsafe {
        let screen = [
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        ];
        let thread = GetWindowThreadProcessId(GetForegroundWindow(), None);
        (screen, GetKeyboardLayout(thread))
    }
}

fn layout_fn(layout: HKL) -> impl Fn(char) -> Option<i16> {
    move |c| {
        let mut units = [0u16; 2];
        // SAFETY: VkKeyScanExW is a pure lookup in the layout.
        (c.encode_utf16(&mut units).len() == 1).then(|| unsafe { VkKeyScanExW(units[0], layout) })
    }
}

impl WinInput {
    fn check_drive_focus(&self, events: &[PlannedEvent], target: TargetBinding) -> Result<(), String> {
        let mut cursor = POINT::default();
        // SAFETY: plain reads; results are checked before use.
        let (cursor, front) = unsafe {
            let _ = GetCursorPos(&mut cursor);
            (cursor, GetForegroundWindow())
        };
        let on_target = |x: f64, y: f64| {
            // SAFETY: a plain query; the window is checked against the target.
            owned_by(
                unsafe {
                    WindowFromPoint(POINT {
                        x: x.floor() as i32,
                        y: y.floor() as i32,
                    })
                },
                target,
            )
        };
        keys::require_on_target(
            events,
            (cursor.x as f64, cursor.y as f64),
            &on_target,
            owned_by(front, target),
        )
    }

    fn drive(&mut self, events: &[PlannedEvent], target: Option<TargetBinding>) -> Result<&'static str, String> {
        let mut i = 0;
        while i < events.len() {
            if let PlannedEvent::Sleep { ms } = events[i] {
                std::thread::sleep(Duration::from_millis(ms));
                i += 1;
                continue;
            }
            let end = (i..events.len())
                .find(|&k| matches!(events[k], PlannedEvent::Sleep { .. }))
                .unwrap_or(events.len());
            let slice = &events[i..end];
            // Re-check user modifiers and target focus before every SendInput burst.
            // SAFETY: GetAsyncKeyState only reads key state.
            keys::modifier_guard(
                &|vk| unsafe { GetAsyncKeyState(vk as i32) } < 0,
                &keys::held_vks(&self.held),
            )?;
            if let Some(target) = target
                && let Err(e) = self.check_drive_focus(slice, target)
            {
                let _ = self.release_all();
                return Err(e);
            }
            let (screen, layout) = screen_and_layout();
            keys::drive(
                slice,
                screen,
                &layout_fn(layout),
                &mut self.held,
                &mut send,
                &mut |ms| std::thread::sleep(Duration::from_millis(ms)),
            )?;
            i = end;
        }
        if events.is_empty() {
            // SAFETY: empty batch still honors modifier guard.
            keys::modifier_guard(
                &|vk| unsafe { GetAsyncKeyState(vk as i32) } < 0,
                &keys::held_vks(&self.held),
            )?;
        }
        Ok("hid-events")
    }
}

impl Input for WinInput {
    fn name(&self) -> &'static str {
        "win32"
    }

    fn post(
        &mut self,
        events: &[PlannedEvent],
        mode: Mode,
        target: Option<TargetBinding>,
    ) -> Result<&'static str, String> {
        match mode {
            Mode::Background => self.background_events(events, target.ok_or("no_target_app")?),
            Mode::Drive => self.drive(events, target),
            Mode::DryRun | Mode::Guide => Err("bad_command: nothing is posted in this mode".into()),
        }
    }

    fn open_app(&mut self, name: &str, mode: Mode, target: Option<TargetBinding>) -> Result<&'static str, String> {
        super::launch::open_app(name, mode, target)
    }

    fn held(&self) -> Vec<String> {
        let mut names = self.held.names();
        names.extend(self.bg_keys.iter().map(|(_, _, l)| l.clone()));
        names.extend(self.bg_buttons.iter().map(|(_, b, _, _)| button_label(*b)));
        names
    }

    fn release_all(&mut self) -> Result<Vec<String>, String> {
        let mut released = self.release_with(keys::release_records)?;
        released.extend(self.release_background(false)?);
        Ok(released)
    }

    fn let_go(&mut self) -> Result<Vec<String>, String> {
        let mut released = self.release_with(keys::let_go_records)?;
        released.extend(self.release_background(true)?);
        Ok(released)
    }
}

type Records = fn(&Held, keys::VirtualScreen, &dyn Fn(char) -> Option<i16>) -> Vec<keys::Record>;

impl WinInput {
    fn release_with(&mut self, records_for: Records) -> Result<Vec<String>, String> {
        if self.held.is_empty() {
            return Ok(Vec::new());
        }
        let names = self.held.names();
        let (screen, layout) = screen_and_layout();
        let records = records_for(&self.held, screen, &layout_fn(layout));
        // Forget them either way: retrying a blocked release would only repeat.
        self.held.clear();
        if send(&records) < records.len() {
            return Err(format!("input: Windows blocked releasing {}", names.join(", ")));
        }
        Ok(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_guide_and_shell_open_are_refused() {
        let mut input = WinInput::default();
        let err = input
            .post(&[PlannedEvent::Sleep { ms: 1 }], Mode::DryRun, None)
            .unwrap_err();
        assert!(err.contains("bad_command"), "{err}");

        let err = input
            .post(&[PlannedEvent::Sleep { ms: 1 }], Mode::Guide, None)
            .unwrap_err();
        assert!(err.contains("bad_command"), "{err}");

        let err = input.open_app("cmd.exe /c whoami", Mode::Background, None).unwrap_err();
        assert!(err.contains("bad_command"), "{err}");

        let err = input
            .open_app("definitely-missing-stage4-app", Mode::Background, None)
            .unwrap_err();
        assert!(err.contains("open_not_found"), "{err}");
    }

    #[test]
    fn background_held_tracking_clears_even_if_window_vanished() {
        let mut input = WinInput::default();
        input.bg_target = Some(TargetBinding { pid: 0, start_time: 0 });
        input.bg_keys.push((0, 0x41, "vk:0x41".into()));
        input.bg_buttons.push((0, Button::Left, 100.0, 100.0));
        assert_eq!(input.held(), vec!["vk:0x41", "mouse"]);
        let released = input.release_all().unwrap();
        assert_eq!(released, vec!["vk:0x41", "mouse"]);
        assert!(input.held().is_empty());
    }
}
