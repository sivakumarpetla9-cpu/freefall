//! End to end on a real Windows desktop (the windows-latest runner): the real
//! backends against the Win32 fixture app and the real brain with a scripted
//! fake model. Private mode, background mode: the client reads the fixture's
//! UI Automation tree, the scripted planner types into the Name field and
//! presses the button by element number, and the fixture reports the press.
//! Also: a full-screen frame, and the hooks seeing Esc twice.
//!
//! These inject input and capture the screen, so they only run when
//! FREEFALL_WINDOWS_E2E=1 (CI sets it) and FREEFALL_PYTHON points at a Python
//! with the brain installed. Elsewhere they return at once.
#![cfg(windows)]

use std::cell::RefCell;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use freefall_client_core::backend::{Accessibility, AxAction, Capture, Frame, Input};
use freefall_client_core::privacy::{self, AxNode, CapturePlan, CaptureScope, TargetBinding, WindowInfo};
use freefall_client_core::protocol::{AxElement, BrainEvent, DisplayInfo, Mode};
use freefall_client_core::safety::{Decision, InputArbiter};
use freefall_client_core::transport::WsTransport;
use freefall_client_core::{Client, ClientConfig};
use freefall_windows::{CLIENT_NAME, win};

const SECRET: &str = "fixture-secret-7f3a";

fn enabled() -> bool {
    if std::env::var("FREEFALL_WINDOWS_E2E").as_deref() != Ok("1") {
        eprintln!("skipped: set FREEFALL_WINDOWS_E2E=1 on a Windows desktop you can give to the test");
        return false;
    }
    true
}

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn lines(child: &mut Child) -> Receiver<String> {
    let (tx, rx) = channel();
    let out = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

/// The real brain with the scripted fake model, reading its replies from `script`.
fn brain(script: &PathBuf) -> Option<(Proc, String)> {
    let Ok(python) = std::env::var("FREEFALL_PYTHON") else {
        eprintln!("skipped: set FREEFALL_PYTHON to a Python with the brain installed");
        return None;
    };
    let root = repo();
    let data = root.join(".scratch").join("fake-brain-windows");
    std::fs::create_dir_all(&data).unwrap();
    let mut child = Command::new(python)
        .arg(root.join("clients").join("scripts").join("fake_brain.py"))
        .args(["--provider", "fake:scripted", "--data-dir"])
        .arg(&data)
        .current_dir(&root)
        .env("FREEFALL_FAKE_SCRIPT_FILE", script)
        .env_remove("OPENAI_API_KEY")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("GEMINI_API_KEY")
        .env_remove("OPENROUTER_API_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("start the fake brain");
    let rx = lines(&mut child);
    let line = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("fake brain printed no port");
    let port = line
        .trim()
        .strip_prefix("PORT ")
        .unwrap_or_else(|| panic!("fake brain said {line:?}"))
        .to_string();
    Some((Proc(child), format!("ws://127.0.0.1:{port}/v1/session")))
}

struct Fixture {
    _proc: Proc,
    pid: u32,
    out: Receiver<String>,
}

fn fixture() -> Fixture {
    let mut child = Command::new(env!("CARGO_BIN_EXE_freefall-fixture"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the fixture");
    let out = lines(&mut child);
    let ready = out.recv_timeout(Duration::from_secs(10)).expect("fixture not ready");
    let pid = ready
        .strip_prefix("ready pid=")
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("{ready:?}"));
    Fixture {
        _proc: Proc(child),
        pid,
        out,
    }
}

/// Records every tree the real backend returns.
struct RecordingAx {
    inner: Box<dyn Accessibility>,
    trees: Rc<RefCell<Vec<Vec<AxNode>>>>,
    reads: Rc<RefCell<Vec<TargetBinding>>>,
}

impl Accessibility for RecordingAx {
    fn tree(&mut self, target: TargetBinding, region: [f64; 4], frame: [u32; 2]) -> Result<Vec<AxNode>, String> {
        self.reads.borrow_mut().push(target);
        let t = self.inner.tree(target, region, frame)?;
        self.trees.borrow_mut().push(t.clone());
        Ok(t)
    }
    fn act(&mut self, target: TargetBinding, element: &AxElement, action: &AxAction) -> Result<&'static str, String> {
        self.inner.act(target, element, action)
    }
}

/// Owner, width and height of one captured frame.
type FrameRecord = (Option<TargetBinding>, u32, u32);

/// Records the owner and size of every frame.
struct RecordingCapture {
    inner: Box<dyn Capture>,
    frames: Rc<RefCell<Vec<FrameRecord>>>,
}

impl Capture for RecordingCapture {
    fn displays(&self) -> Vec<DisplayInfo> {
        self.inner.displays()
    }
    fn display_bounds(&self, display: u32) -> Option<[f64; 4]> {
        self.inner.display_bounds(display)
    }
    fn windows(&self) -> Vec<WindowInfo> {
        self.inner.windows()
    }
    fn grab(&mut self, display: u32, plan: &CapturePlan) -> Result<Frame, String> {
        let f = self.inner.grab(display, plan)?;
        assert_eq!(&f.jpeg[..2], &[0xFF, 0xD8], "a JPEG");
        self.frames.borrow_mut().push((f.owner, f.width, f.height));
        Ok(f)
    }
}

fn values(nodes: &[AxNode], out: &mut Vec<String>) {
    for n in nodes {
        out.extend(n.value.clone());
        out.extend(n.title.clone());
        out.extend(n.label.clone());
        values(&n.children, out);
    }
}

#[test]
fn private_background_session_types_and_presses_through_ui_automation() {
    if !enabled() {
        return;
    }
    let script = repo().join(".scratch").join("windows-e2e-script.txt");
    std::fs::create_dir_all(script.parent().unwrap()).unwrap();
    std::fs::write(&script, "done \"nothing yet\"\n").unwrap();
    let Some((_brain, url)) = brain(&script) else { return };
    win::init().unwrap();
    let fx = fixture();

    let deadline = Instant::now() + Duration::from_secs(10);
    let target = loop {
        match win::find_target("freefall-fixture") {
            Ok(t) => break t,
            Err(e) if Instant::now() > deadline => panic!("{e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    assert_eq!(target.pid, fx.pid);

    let mut b = win::backends(Some(target)).unwrap();
    let trees = Rc::new(RefCell::new(Vec::new()));
    let reads = Rc::new(RefCell::new(Vec::new()));
    let frames = Rc::new(RefCell::new(Vec::new()));
    b.ax = Box::new(RecordingAx {
        inner: b.ax,
        trees: trees.clone(),
        reads: reads.clone(),
    });
    b.capture = Box::new(RecordingCapture {
        inner: b.capture,
        frames: frames.clone(),
    });

    let mut cfg = ClientConfig::new(CLIENT_NAME);
    cfg.mode = Mode::Background;
    cfg.scope = CaptureScope::Private {
        display: 1,
        binding: target,
        name: "freefall-fixture".into(),
    };
    assert_eq!(cfg.platform.as_deref(), Some("windows"));
    let t = WsTransport::connect(&url, Duration::from_secs(5)).unwrap();
    let mut c = Client::new(cfg, t, b);
    c.start(Duration::from_secs(10)).unwrap();
    assert!(c.capture_once().unwrap(), "first Private-mode frame: {:?}", c.log);

    // Number the elements exactly as the client did, then script the planner.
    let (owner, w, h) = *frames.borrow().last().unwrap();
    assert_eq!(owner, Some(target), "Private-mode frames come from the target only");
    let tree = trees.borrow().last().unwrap().clone();
    let (table, _) = privacy::element_table(&tree, target, [w, h]);
    let field = table
        .iter()
        .find(|e| e.role == "field")
        .unwrap_or_else(|| panic!("no field in {table:?}"));
    let button = table
        .iter()
        .find(|e| e.title.as_deref() == Some("Press me"))
        .unwrap_or_else(|| panic!("no button in {table:?}"));
    assert_eq!(
        table.iter().filter(|e| e.role == "field").count(),
        1,
        "the password field is never listed: {table:?}"
    );
    std::fs::write(
        &script,
        format!(
            "type #{} \"hello from freefall\"\npress #{}\ndone \"typed and pressed\"\n",
            field.n.unwrap(),
            button.n.unwrap()
        ),
    )
    .unwrap();

    c.send_text("fill in the name and press the button").unwrap();
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut last = Instant::now();
    loop {
        assert!(
            Instant::now() < deadline,
            "task did not finish: {:?} {:?}",
            c.results,
            c.log
        );
        if let Some(BrainEvent::TaskUpdated(t)) = c.pump(Duration::from_millis(100)).unwrap()
            && t.state == "done"
        {
            break;
        }
        if last.elapsed() > Duration::from_millis(500) {
            c.capture_once().unwrap();
            last = Instant::now();
        }
    }
    let via: Vec<String> = c
        .results
        .iter()
        .map(|r| r.observed.as_ref().map(|o| o["via"].to_string()).unwrap_or_default())
        .collect();
    assert!(c.results.iter().all(|r| r.ok), "{:?}", c.results);
    assert!(via.iter().any(|v| v.contains("ax-value")), "{via:?}");
    assert!(via.iter().any(|v| v.contains("ax-press")), "{via:?}");
    let pressed = fx
        .out
        .recv_timeout(Duration::from_secs(5))
        .expect("the fixture saw no press");
    assert_eq!(pressed, "pressed name=hello from freefall");

    // Privacy: the secret never left the client, nothing else was read.
    let mut seen = Vec::new();
    for t in trees.borrow().iter() {
        values(t, &mut seen);
    }
    assert!(
        !seen.iter().any(|v| v.contains(SECRET)),
        "the password field was read: {seen:?}"
    );
    assert!(reads.borrow().iter().all(|r| *r == target));
    assert!(frames.borrow().iter().all(|(o, _, _)| *o == Some(target)));
}

#[test]
fn full_screen_capture_sends_the_primary_display() {
    if !enabled() {
        return;
    }
    // Each step is logged first, so a crash in native code names its call.
    eprintln!("capture e2e: backends");
    win::init().unwrap();
    let mut b = win::backends(None).unwrap();
    let bounds = b.capture.display_bounds(1).unwrap();
    eprintln!("capture e2e: display 1 is {bounds:?}, grabbing");
    let plan = privacy::plan_capture(&CaptureScope::FullScreen { display: 1 }, bounds, &[]).unwrap();
    let f = b.capture.grab(1, &plan).unwrap();
    eprintln!("capture e2e: frame {}x{}", f.width, f.height);
    assert_eq!(&f.jpeg[..2], &[0xFF, 0xD8]);
    assert_eq!(f.owner, None);
    assert!(f.width as f64 <= bounds[2] && f.width <= 1920 && f.height > 0);
}

#[test]
fn the_hooks_see_the_users_escape_twice_and_ignore_the_agents() {
    if !enabled() {
        return;
    }
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        INPUT, INPUT_0, INPUT_KEYBOARD, KEYBD_EVENT_FLAGS, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput, VK_ESCAPE,
    };
    let monitor = win::monitor::Monitor::start().unwrap();
    let esc = |extra: usize| {
        let key = |flags| INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VK_ESCAPE,
                    wScan: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: extra,
                },
            },
        };
        let inputs = [key(KEYBD_EVENT_FLAGS(0)), key(KEYEVENTF_KEYUP)];
        // SAFETY: two initialized keyboard records.
        unsafe { SendInput(&inputs, size_of::<INPUT>() as i32) };
        std::thread::sleep(Duration::from_millis(50));
    };
    // The agent's own Esc (tagged) twice: ignored.
    esc(freefall_windows::keys::EXTRA_INFO);
    esc(freefall_windows::keys::EXTRA_INFO);
    std::thread::sleep(Duration::from_millis(200));
    let mut a = InputArbiter::new();
    let decisions: Vec<Decision> = monitor.drain().into_iter().map(|e| a.observe(e, true)).collect();
    assert!(!decisions.is_empty(), "the hooks saw nothing");
    assert!(decisions.iter().all(|d| *d == Decision::Ignore), "{decisions:?}");
    // The same keys untagged (as if the user pressed them): Esc twice stops everything.
    esc(0);
    esc(0);
    std::thread::sleep(Duration::from_millis(200));
    let decisions: Vec<Decision> = monitor.drain().into_iter().map(|e| a.observe(e, true)).collect();
    assert!(decisions.contains(&Decision::KillAll), "{decisions:?}");
}

/// Drive mode is not reachable from the binary yet (runner.rs refuses it);
/// this drives the real input backend directly on the runner's desktop.
#[test]
fn drive_holds_are_tracked_released_and_kept_on_the_target() {
    if !enabled() {
        return;
    }
    use freefall_client_core::plan::PlannedEvent;
    use windows::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
    win::init().unwrap();
    let fx = fixture();
    let deadline = Instant::now() + Duration::from_secs(10);
    let target = loop {
        match win::find_target("freefall-fixture") {
            Ok(t) => break t,
            Err(e) if Instant::now() > deadline => panic!("{e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    assert_eq!(target.pid, fx.pid);
    let mut b = win::backends(Some(target)).unwrap();
    // SAFETY: reads key state only.
    let lshift_down = || unsafe { GetAsyncKeyState(0xA0) } < 0;

    // Full screen drive: hold shift, then a second post is not blocked by
    // the agent's own shift (the modifier guard leaves it out).
    let hold = [PlannedEvent::KeyDown { key: "shift".into() }];
    assert_eq!(b.input.post(&hold, Mode::Drive, None).unwrap(), "hid-events");
    assert!(lshift_down());
    assert_eq!(b.input.held(), ["shift"]);
    assert!(
        b.input
            .post(&[PlannedEvent::Sleep { ms: 1 }], Mode::Drive, None)
            .is_ok(),
        "own hold is not the user's"
    );
    // Esc twice, takeover and exit all go through release_all.
    assert_eq!(b.input.release_all().unwrap(), ["shift"]);
    assert!(!lshift_down(), "shift is up again");
    assert!(b.input.held().is_empty());

    // Private mode drive: a point far outside the fixture's window is refused
    // before anything is sent (the fixture sits at 120,120, 440x200).
    let away = [
        PlannedEvent::MouseMove { x: 5.0, y: 5.0 },
        PlannedEvent::MouseDown {
            button: freefall_client_core::lines::Button::Left,
        },
    ];
    assert!(
        b.input
            .post(&away, Mode::Drive, Some(target))
            .unwrap_err()
            .contains("off_target_window")
    );
    assert!(b.input.held().is_empty(), "nothing went down");
}

#[test]
fn background_holds_are_tracked_and_released_on_cancel_and_close() {
    if !enabled() {
        return;
    }
    use freefall_client_core::lines::Button;
    use freefall_client_core::plan::PlannedEvent;
    win::init().unwrap();
    let fx = fixture();
    let deadline = Instant::now() + Duration::from_secs(10);
    let target = loop {
        match win::find_target("freefall-fixture") {
            Ok(t) => break t,
            Err(e) if Instant::now() > deadline => panic!("{e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    let mut b = win::backends(Some(target)).unwrap();

    let fx_win = b
        .capture
        .windows()
        .into_iter()
        .find(|w| w.owner == target)
        .expect("fixture window present");
    assert!(fx_win.on_screen);
    // Bring the isolated fixture above any overlapping IDE/editor windows so WindowFromPoint hits it.
    assert_eq!(b.input.open_app("freefall-fixture", Mode::Background, Some(target)).unwrap(), "pid-events");
    let inside_x = fx_win.rect[0] + fx_win.rect[2] * 0.5;
    let inside_y = fx_win.rect[1] + fx_win.rect[3] * 0.5;
    // Hold a key and left mouse button strictly inside the verified fixture window bounds.
    let hold = [
        PlannedEvent::KeyDown { key: "a".into() },
        PlannedEvent::MouseMove { x: inside_x, y: inside_y },
        PlannedEvent::MouseDown { button: Button::Left },
    ];
    assert_eq!(b.input.post(&hold, Mode::Background, Some(target)).unwrap(), "pid-events");
    let held = b.input.held();
    assert!(held.contains(&"mouse".to_string()) && !held.is_empty(), "{held:?}");
    let released = b.input.release_all().unwrap();
    assert!(released.contains(&"mouse".to_string()), "{released:?}");
    assert!(b.input.held().is_empty());

    // Partial failure (moving off target to 5,5) must auto-release held mouse button cleanly.
    let mid_fail = [
        PlannedEvent::MouseMove { x: inside_x, y: inside_y },
        PlannedEvent::MouseDown { button: Button::Left },
        PlannedEvent::MouseMove { x: 5.0, y: 5.0 },
        PlannedEvent::MouseDown { button: Button::Left },
    ];
    assert_eq!(
        b.input.post(&mid_fail, Mode::Background, Some(target)).unwrap_err(),
        "off_target_window"
    );
    assert!(b.input.held().is_empty(), "held background input must release on error");
    drop(fx);
}

#[test]
fn window_disappearance_and_safe_launcher_behave_cleanly() {
    if !enabled() {
        return;
    }
    win::init().unwrap();
    let fx = fixture();
    let deadline = Instant::now() + Duration::from_secs(10);
    let target = loop {
        match win::find_target("freefall-fixture") {
            Ok(t) => break t,
            Err(e) if Instant::now() > deadline => panic!("{e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    let mut b = win::backends(Some(target)).unwrap();
    let bounds = b.capture.display_bounds(1).unwrap();
    let plan = privacy::plan_capture(
        &CaptureScope::Private {
            display: 1,
            binding: target,
            name: "freefall-fixture".into(),
        },
        bounds,
        &b.capture.windows(),
    )
    .unwrap();
    let f = b.capture.grab(1, &plan).unwrap();
    assert!(f.width > 0 && f.height > 0);
    assert!(!b.ax.tree(target, plan.region, [f.width, f.height]).unwrap().is_empty());

    // Close the fixture window: capture, UIA, and input all fail closed without panicking.
    drop(fx);
    std::thread::sleep(Duration::from_millis(200));
    assert!(b.ax.tree(target, plan.region, [f.width, f.height]).is_err());
    assert!(b.capture.grab(1, &plan).is_err());

    // Safe launcher rejects shell injection, rejects missing apps, and launches isolated freefall-fixture.
    let mut launcher = win::input::WinInput::default();
    assert!(
        launcher
            .open_app("cmd.exe /c echo hi", Mode::Background, None)
            .unwrap_err()
            .contains("bad_command")
    );
    assert!(
        launcher
            .open_app("missing-stage4-binary", Mode::Background, None)
            .unwrap_err()
            .contains("open_not_found")
    );
    assert_eq!(launcher.open_app("freefall-fixture", Mode::Background, None).unwrap(), "pid-events");
    let launched = win::find_target("freefall-fixture").expect("launched fixture window discoverable");
    // Clean up only the test fixture process we launched.
    let _ = Command::new("taskkill")
        .args(["/PID", &launched.pid.to_string(), "/T", "/F"])
        .output();
}

#[test]
fn mouse_click_scroll_and_modifier_combo_on_isolated_fixture() {
    if !enabled() {
        return;
    }
    use freefall_client_core::lines::Button;
    use freefall_client_core::plan::PlannedEvent;
    win::init().unwrap();
    let fx = fixture();
    let deadline = Instant::now() + Duration::from_secs(10);
    let target = loop {
        match win::find_target("freefall-fixture") {
            Ok(t) => break t,
            Err(e) if Instant::now() > deadline => panic!("{e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    let mut b = win::backends(Some(target)).unwrap();
    assert_eq!(b.input.open_app("freefall-fixture", Mode::Background, Some(target)).unwrap(), "pid-events");

    // 1. Background mouse move + left click on "Press me" button at [120+100+70=290, 120+110+17=247], plus right-click and scroll on Name box [250, 145].
    let bg_mouse = [
        PlannedEvent::MouseMove { x: 250.0, y: 145.0 },
        PlannedEvent::MouseDown { button: Button::Right },
        PlannedEvent::MouseUp { button: Button::Right },
        PlannedEvent::Scroll { dx: 0, dy: -2 },
        PlannedEvent::MouseMove { x: 290.0, y: 247.0 },
        PlannedEvent::MouseDown { button: Button::Left },
        PlannedEvent::MouseUp { button: Button::Left },
    ];
    assert_eq!(b.input.post(&bg_mouse, Mode::Background, Some(target)).unwrap(), "pid-events");
    let first_press = fx.out.recv_timeout(Duration::from_secs(5)).expect("background click triggered button");
    assert_eq!(first_press, "pressed name=");

    // 2. Private-scoped Drive mouse click, text, Ctrl+A modifier combo replacement, and button click on the fixture window only.
    assert_eq!(b.input.open_app("freefall-fixture", Mode::Drive, Some(target)).unwrap(), "pid-events");
    let drive_events = [
        PlannedEvent::MouseMove { x: 250.0, y: 145.0 },
        PlannedEvent::MouseDown { button: Button::Left },
        PlannedEvent::MouseUp { button: Button::Left },
        PlannedEvent::Sleep { ms: 30 },
        PlannedEvent::Unicode { text: "abc".into() },
        PlannedEvent::Sleep { ms: 20 },
        PlannedEvent::KeyDown { key: "control".into() },
        PlannedEvent::KeyDown { key: "a".into() },
        PlannedEvent::KeyUp { key: "a".into() },
        PlannedEvent::KeyUp { key: "control".into() },
        PlannedEvent::Sleep { ms: 20 },
        PlannedEvent::Unicode { text: "xy".into() },
        PlannedEvent::Sleep { ms: 20 },
        PlannedEvent::MouseMove { x: 290.0, y: 247.0 },
        PlannedEvent::MouseDown { button: Button::Left },
        PlannedEvent::MouseUp { button: Button::Left },
    ];
    assert_eq!(b.input.post(&drive_events, Mode::Drive, Some(target)).unwrap(), "hid-events");
    assert!(b.input.held().is_empty());
    let second_press = fx.out.recv_timeout(Duration::from_secs(5)).expect("drive combo + click triggered button");
    assert_eq!(second_press, "pressed name=xy");
}

#[test]
fn scoped_ocr_captures_masks_fixture_password_and_clears_on_close() {
    if !enabled() {
        return;
    }
    win::init().unwrap();
    let fx = fixture();
    let deadline = Instant::now() + Duration::from_secs(10);
    let target = loop {
        match win::find_target("freefall-fixture") {
            Ok(t) => break t,
            Err(e) if Instant::now() > deadline => panic!("{e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    assert_eq!(target.pid, fx.pid);

    let mut cap = win::capture::WinCapture::new(Some(target)).expect("WinCapture");
    let mut ax = win::ax::WinAx::new().expect("WinAx");
    let scoped = win::ocr::ScopedOcr::new().expect("ScopedOcr");
    let bounds = cap.display_bounds(1).expect("display 1 bounds");
    let plan = privacy::plan_capture(
        &CaptureScope::Private {
            display: 1,
            binding: target,
            name: "freefall-fixture".into(),
        },
        bounds,
        &cap.windows(),
    )
    .expect("Private capture plan");

    // Repeated local capture + UIA + sanitized OCR across 3 frames using reused engine.
    for _ in 0..3 {
        let (raw, state) = scoped
            .capture_screen_state(&mut cap, &mut ax, target, 1, &plan)
            .expect("capture_screen_state");
        assert!(raw.width > 0 && raw.height > 0);
        assert_eq!(state.owner, Some(target));

        // Password box on live fixture must be excluded from UIA elements AND discovered for masking.
        assert_eq!(
            state.uia_elements.iter().filter(|e| e.role == "field").count(),
            1,
            "UIA password field stays excluded: {:?}",
            state.uia_elements
        );
        let btn = state
            .uia_elements
            .iter()
            .find(|e| e.title.as_deref() == Some("Press me"))
            .expect("Press me UIA button");
        let btn_n = btn.n.expect("UIA action id");
        assert_eq!(state.action_element(btn_n).unwrap().title.as_deref(), Some("Press me"));
        let unused_n = state.uia_elements.iter().filter_map(|e| e.n).max().unwrap_or(0) + 1;
        assert!(state.action_element(unused_n).is_none());

        let ocr_text: String = state
            .ocr_observations
            .iter()
            .map(|o| o.text.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            ocr_text.contains("press") || ocr_text.contains("name"),
            "expected visible fixture labels in OCR output, got {ocr_text:?}"
        );
        assert!(
            !ocr_text.contains("7f3a") && !ocr_text.contains(SECRET),
            "password secret leaked into live OCR: {ocr_text:?}"
        );
        for obs in &state.ocr_observations {
            assert_eq!(obs.source, "ocr");
            assert_eq!(obs.confidence, None);
            assert_eq!(obs.owner, target);
            assert!(obs.rect_px[2] > 0 && obs.rect_px[3] > 0);
            assert!(obs.rect_px[0] + obs.rect_px[2] <= raw.width as i64);
            assert!(obs.rect_px[1] + obs.rect_px[3] <= raw.height as i64);
            assert!(obs.rect_norm1000.iter().all(|&v| (0..=1000).contains(&v)));
        }
    }

    // FullScreen plan refuses capture_screen_state fail-closed.
    let fs_plan = privacy::plan_capture(&CaptureScope::FullScreen { display: 1 }, bounds, &[]).unwrap();
    assert!(scoped.capture_screen_state(&mut cap, &mut ax, target, 1, &fs_plan).is_err());

    // Closing the fixture clears/fails subsequent capture_screen_state cleanly without leaking.
    drop(fx);
    std::thread::sleep(Duration::from_millis(200));
    assert!(scoped.capture_screen_state(&mut cap, &mut ax, target, 1, &plan).is_err());
}

#[test]
fn grounding_resolves_fixture_controls_on_live_desktop_without_auto_click() {
    if !enabled() {
        return;
    }
    use freefall_client_core::grounding::{
        CoordinateAuth, GroundOutcome, GroundRequest, GroundRejection, VisualTarget, authorize_coordinate_action, ground,
        validate_uia_reference,
    };
    use freefall_client_core::privacy::ProcessProbe;
    use freefall_client_core::safety::ConfirmPolicy;

    struct LiveProbe;
    impl ProcessProbe for LiveProbe {
        fn start_time(&self, pid: u32) -> Option<u64> {
            win::probe::start_time(pid)
        }
    }

    win::init().unwrap();
    let fx = fixture();
    let deadline = Instant::now() + Duration::from_secs(10);
    let target = loop {
        match win::find_target("freefall-fixture") {
            Ok(t) => break t,
            Err(e) if Instant::now() > deadline => panic!("{e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    assert_eq!(target.pid, fx.pid);

    let mut cap = win::capture::WinCapture::new(Some(target)).expect("WinCapture");
    let mut ax = win::ax::WinAx::new().expect("WinAx");
    let scoped = win::ocr::ScopedOcr::new().expect("ScopedOcr");
    let bounds = cap.display_bounds(1).expect("display 1 bounds");
    let windows = cap.windows();
    let plan = privacy::plan_capture(
        &CaptureScope::Private {
            display: 1,
            binding: target,
            name: "freefall-fixture".into(),
        },
        bounds,
        &windows,
    )
    .expect("Private capture plan");

    let (_raw, mut state) = scoped
        .capture_screen_state(&mut cap, &mut ax, target, 1, &plan)
        .expect("capture_screen_state");
    state.frame_seq = Some(1);

    // Live UIA controls match natural language with verified #N IDs and physical coordinates.
    match ground(&state, &GroundRequest::new("Name text field")) {
        GroundOutcome::Uia(m) => {
            assert_eq!(m.element.role, "field");
            assert!(validate_uia_reference(&state, 1, m.uia_id, Some(&m.element), &LiveProbe).is_ok());
        }
        other => panic!("expected live UIA Name field, got {other:?}"),
    }
    match ground(&state, &GroundRequest::new("click Press me button")) {
        GroundOutcome::Uia(m) => {
            assert_eq!(m.element.role, "button");
            assert_eq!(m.element.title.as_deref(), Some("Press me"));
            assert!(validate_uia_reference(&state, 1, m.uia_id, Some(&m.element), &LiveProbe).is_ok());
        }
        other => panic!("expected live UIA Press me button, got {other:?}"),
    }

    // Stale frame fails closed.
    let mut stale = GroundRequest::new("Press me");
    stale.expected_frame_seq = Some(99);
    assert_eq!(
        ground(&state, &stale),
        GroundOutcome::Rejected(GroundRejection::StaleFrame {
            expected: 99,
            actual: Some(1)
        })
    );

    // OCR visual target against live window verifies window/bounds and refuses unconfirmed click.
    if let Some(obs) = state.ocr_observations.first().cloned() {
        let visual = VisualTarget {
            label: obs.text,
            role: "ocr_line".into(),
            rect_px: obs.rect_px,
            center_px: obs.center_px,
            center_global: (
                state.region[0] + (obs.center_px[0] as f64 + 0.5) * (state.region[2] / state.frame[0] as f64),
                state.region[1] + (obs.center_px[1] as f64 + 0.5) * (state.region[3] / state.frame[1] as f64),
            ),
            confidence: 0.9,
            owner: target,
            frame_seq: Some(1),
            requires_confirmation: true,
        };
        let deny = CoordinateAuth {
            session_mode: Mode::Background,
            action_mode: Mode::Background,
            drive_consent: false,
            confirm_policy: ConfirmPolicy::Deny,
            confirmed_by_user: false,
            require_confirmation: true,
        };
        assert!(
            authorize_coordinate_action(&state, &visual, deny, &windows, &LiveProbe, None)
                .unwrap_err()
                .contains("confirmation_required")
        );
        let allow = CoordinateAuth {
            confirm_policy: ConfirmPolicy::Approve,
            confirmed_by_user: true,
            ..deny
        };
        assert!(authorize_coordinate_action(&state, &visual, allow, &windows, &LiveProbe, None).is_ok());
    }

    // Verify no automatic click fired on the live fixture.
    assert!(fx.out.try_recv().is_err(), "grounding must never click automatically");
}

#[test]
fn executes_multistep_plan_on_live_fixture_and_verifies_screen_state() {
    if !enabled() {
        return;
    }
    use freefall_client_core::task_executor::{ExecutionOptions, ExecutionStatus};
    use freefall_client_core::task_planner::{MAX_PLAN_STEPS, PlanOutcome};
    use freefall_client_core::transport::mem_pair;

    win::init().unwrap();
    let fx = fixture();
    let deadline = Instant::now() + Duration::from_secs(10);
    let target = loop {
        match win::find_target("freefall-fixture") {
            Ok(t) => break t,
            Err(e) if Instant::now() > deadline => panic!("{e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    assert_eq!(target.pid, fx.pid);

    let (client_end, _brain_end) = mem_pair();
    let backends = win::backends(Some(target)).expect("win::backends");
    let mut cfg = ClientConfig::new(CLIENT_NAME);
    cfg.mode = Mode::Background;
    cfg.scope = CaptureScope::Private {
        display: 1,
        binding: target,
        name: "freefall-fixture".into(),
    };
    let mut client = Client::new(cfg, client_end, backends);
    assert!(client.capture_once().expect("initial capture"));

    // Plan multi-step workflow cleanly via TaskPlanner against live UIA tree.
    let plan = match client.plan_task(
        "Focus Name field and type hello into Name field and click Press me button and verify \"hello\"",
        MAX_PLAN_STEPS,
    ) {
        PlanOutcome::Ready(p) => p,
        other => panic!("expected Ready plan on live fixture, got {other:?}"),
    };
    assert!(plan.validated);
    assert_eq!(plan.steps.len(), 4);

    // Execute sequentially on live Windows fixture.
    let report = client.execute_task_plan(&plan, &ExecutionOptions::default());
    assert_eq!(report.status, ExecutionStatus::Succeeded, "{report:?}");
    assert_eq!(report.steps_completed, 4);
    assert!(report.final_frame_seq.is_some());

    // Confirm real Win32 fixture received button click with typed value "hello".
    let pressed = fx.out.recv_timeout(Duration::from_secs(5)).expect("fixture button output");
    assert_eq!(pressed, "pressed name=hello");

    // Verify invalid/unvalidated plan fails closed without side effects.
    let mut bad_plan = plan.clone();
    bad_plan.validated = false;
    assert_eq!(
        client.execute_task_plan(&bad_plan, &ExecutionOptions::default()).status,
        ExecutionStatus::Rejected
    );
}

#[test]
fn verifies_outcome_recovers_stale_focus_and_blocks_duplicate_mutation_on_live_fixture() {
    if !enabled() {
        return;
    }
    use freefall_client_core::task_executor::{
        ExecutionOptions, ExecutionStatus, RecoveryKind, VerificationStatus,
    };
    use freefall_client_core::task_planner::{MAX_PLAN_STEPS, PlanOutcome};
    use freefall_client_core::transport::mem_pair;

    win::init().unwrap();
    let fx = fixture();
    let deadline = Instant::now() + Duration::from_secs(10);
    let target = loop {
        match win::find_target("freefall-fixture") {
            Ok(t) => break t,
            Err(e) if Instant::now() > deadline => panic!("{e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    assert_eq!(target.pid, fx.pid);

    let (client_end, _brain_end) = mem_pair();
    let backends = win::backends(Some(target)).expect("win::backends");
    let mut cfg = ClientConfig::new(CLIENT_NAME);
    cfg.mode = Mode::Background;
    cfg.scope = CaptureScope::Private {
        display: 1,
        binding: target,
        name: "freefall-fixture".into(),
    };
    let mut client = Client::new(cfg, client_end, backends);
    assert!(client.capture_once().expect("initial capture"));

    // 1. Live multi-step execution verifies outcome status cleanly and clicks once.
    let ok_plan = match client.plan_task(
        "Type stage55 into Name field and click Press me button and verify \"stage55\"",
        MAX_PLAN_STEPS,
    ) {
        PlanOutcome::Ready(p) => p,
        other => panic!("expected Ready plan, got {other:?}"),
    };
    let ok_rep = client.execute_task_plan(&ok_plan, &ExecutionOptions::default());
    assert_eq!(ok_rep.status, ExecutionStatus::Succeeded, "{ok_rep:?}");
    assert!(!ok_rep.requires_user_intervention);
    assert_eq!(ok_rep.completed_steps, vec![1, 2, 3]);
    assert!(
        ok_rep
            .step_results
            .iter()
            .all(|s| s.verification.status == VerificationStatus::VerifiedSuccess && s.verification.target_verified)
    );
    assert_eq!(
        fx.out.recv_timeout(Duration::from_secs(5)).expect("fixture output"),
        "pressed name=stage55"
    );
    assert!(fx.out.try_recv().is_err(), "must not duplicate click or type");

    // 2. Live failed-outcome detection refuses false success.
    let fail_plan = match client.plan_task("Verify \"missing-live-outcome\"", MAX_PLAN_STEPS) {
        PlanOutcome::Ready(p) => p,
        other => panic!("{other:?}"),
    };
    let fail_rep = client.execute_task_plan(&fail_plan, &ExecutionOptions::default());
    assert_eq!(fail_rep.status, ExecutionStatus::VerificationFailed);
    assert_eq!(
        fail_rep.step_results[0].verification.status,
        VerificationStatus::VerificationFailed
    );
    assert!(fail_rep.requires_user_intervention);

    // 3. Stale UIA ID on a safe FocusTarget step recovers cleanly after Verify refreshes frame.
    let mut focus_plan = match client.plan_task(
        "Verify freefall-fixture and focus Name field",
        MAX_PLAN_STEPS,
    ) {
        PlanOutcome::Ready(p) => p,
        other => panic!("{other:?}"),
    };
    let true_field_id = focus_plan.steps[1].uia_ref.expect("live Name field UIA id");
    // Swap cached Focus step to the button ID so frame check sees a UIA mismatch, triggering safe pre-dispatch recovery!
    let button_id = ok_plan.steps[1].uia_ref.expect("live Press me UIA id");
    assert_ne!(true_field_id, button_id);
    focus_plan.steps[1].uia_ref = Some(button_id);
    let rec_rep = client.execute_task_plan(&focus_plan, &ExecutionOptions::default());
    assert_eq!(rec_rep.status, ExecutionStatus::Succeeded, "{rec_rep:?}");
    assert_eq!(rec_rep.step_results[1].uia_ref, Some(true_field_id));
    assert!(
        rec_rep
            .recovery_attempts
            .iter()
            .any(|r| r.kind == RecoveryKind::ResolveStaleUiaReference && r.succeeded)
    );
    assert!(fx.out.try_recv().is_err(), "focus recovery must never press button");
}

#[test]
fn unified_computer_use_mvp_runs_full_windows_workflow_on_live_fixture() {
    if !enabled() {
        return;
    }
    use freefall_client_core::task_executor::{ExecutionOptions, TaskRunStatus};
    use freefall_client_core::transport::{Incoming, MemTransport, Transport, mem_pair};

    win::init().unwrap();
    let fx = fixture();
    let deadline = Instant::now() + Duration::from_secs(10);
    let target = loop {
        match win::find_target("freefall-fixture") {
            Ok(t) => break t,
            Err(e) if Instant::now() > deadline => panic!("{e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    assert_eq!(target.pid, fx.pid);

    let (client_end, mut brain_end) = mem_pair();
    let backends = win::backends(Some(target)).expect("win::backends");
    let mut cfg = ClientConfig::new(CLIENT_NAME);
    cfg.mode = Mode::Background;
    cfg.scope = CaptureScope::Private {
        display: 1,
        binding: target,
        name: "freefall-fixture".into(),
    };
    let mut client = Client::new(cfg, client_end, backends);

    let mut ocr_cap = win::capture::WinCapture::new(Some(target)).expect("WinCapture");
    let ocr_ax = win::ax::WinAx::new().expect("WinAx");
    let scoped = win::ocr::ScopedOcr::new().expect("ScopedOcr");
    let ocr_hook = &mut |c: &mut Client<MemTransport>| -> Result<(), String> {
        scoped.attach_private_ocr(c, &mut ocr_cap, &ocr_ax).map(|_| ())
    };

    // 1. Open/activate fixture and focus form field through unified entry point.
    let focus_res = client.run_user_task_with_ocr(
        "Open freefall-fixture and focus Name field",
        &ExecutionOptions::default(),
        ocr_hook,
        || false,
    );
    assert_eq!(focus_res.status, TaskRunStatus::Completed, "{focus_res:?}");

    // 2. Read visible screen information (live UIA + masked Windows.Media.Ocr, zero password/WS leak).
    let read_res = client.run_user_task_with_ocr(
        "Read visible screen information",
        &ExecutionOptions::default(),
        ocr_hook,
        || false,
    );
    assert_eq!(read_res.status, TaskRunStatus::Completed, "{read_res:?}");
    let summary = read_res.screen_summary.as_deref().unwrap_or("");
    assert!(summary.contains("Press me"), "expected UIA summary: {summary}");
    assert!(!summary.contains(SECRET) && !summary.contains("7f3a"));
    while let Ok(Some(msg)) = brain_end.recv(Duration::from_millis(1)) {
        if let Incoming::Text(txt) = msg {
            assert!(!txt.contains("[OCR]"), "OCR text must not travel over WS");
            assert!(!txt.contains(SECRET));
        }
    }

    // 3. Enter text into form field, submit via Press me button, and verify outcome.
    let submit_res = client.run_user_task_with_ocr(
        "Type stage56 into Name field and click Press me button and verify \"stage56\"",
        &ExecutionOptions::default(),
        ocr_hook,
        || false,
    );
    assert_eq!(submit_res.status, TaskRunStatus::Completed, "{submit_res:?}");
    assert_eq!(submit_res.completed_steps, vec![1, 2, 3]);
    assert_eq!(
        fx.out.recv_timeout(Duration::from_secs(5)).expect("fixture output"),
        "pressed name=stage56"
    );

    // 4. Closing target stops unified workflow safely.
    drop(fx);
    std::thread::sleep(Duration::from_millis(200));
    let lost_res = client.run_user_task("Read screen", &ExecutionOptions::default());
    assert_eq!(lost_res.status, TaskRunStatus::TargetLost);
    assert!(lost_res.needs_user_intervention);
}

#[test]
fn stage6_ai_mcp_voice_and_tts_end_to_end_on_live_fixture() {
    if !enabled() {
        return;
    }
    use std::collections::VecDeque;

    use freefall_client_core::ai_provider::{
        AiInterpretRequest, AiProviderBackend, AiProviderConfig, AiProviderError, AiProviderKind, ApiKey,
    };
    use freefall_client_core::mcp_client::{
        MCP_PROTOCOL_VERSION, McpError, McpHub, McpServerConfig, McpServerConnection, McpToolPermission, McpTransport,
    };
    use freefall_client_core::tool_orchestrator::{OrchestrationOptions, OrchestrationStatus};
    use freefall_client_core::tts::{TtsConfig, TtsProviderKind};
    use freefall_client_core::voice::{
        AudioCaptureConfig, MicCaptureBackend, RecordedAudio, SttBackend, SttConfig, SttProviderKind, SttResult,
        VoiceError, VoicePipelineStatus, VoiceTaskOptions,
    };
    use freefall_client_core::transport::mem_pair;

    struct FakeMic(Option<Vec<u8>>);
    impl MicCaptureBackend for FakeMic {
        fn is_available(&self) -> Result<Vec<String>, VoiceError> {
            Ok(vec!["Live Test Mic".into()])
        }
        fn start_recording(&mut self, cfg: &AudioCaptureConfig) -> Result<(), VoiceError> {
            cfg.validate()
        }
        fn stop_recording(&mut self) -> Result<RecordedAudio, VoiceError> {
            Ok(RecordedAudio {
                pcm16_le: self.0.take().unwrap_or_default(),
                sample_rate_hz: 16_000,
                channels: 1,
                bits_per_sample: 16,
                duration: Duration::from_secs(1),
            })
        }
        fn cancel_recording(&mut self) {
            self.0 = None;
        }
    }

    struct FakeStt(&'static str);
    impl SttBackend for FakeStt {
        fn transcribe(&self, _audio: &RecordedAudio, _cfg: &SttConfig) -> Result<SttResult, VoiceError> {
            Ok(SttResult {
                text: self.0.into(),
                confidence: Some(0.96),
                language: Some("en".into()),
                provider: "whisper-local".into(),
            })
        }
    }

    struct SeqAi(RefCell<VecDeque<String>>);
    impl AiProviderBackend for SeqAi {
        fn call(&self, _cfg: &AiProviderConfig, _req: &AiInterpretRequest) -> Result<String, AiProviderError> {
            Ok(self
                .0
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| r#"{"status":"completed","summary":"Completed"}"#.into()))
        }
    }

    struct FakeMcp(RefCell<VecDeque<Result<String, McpError>>>);
    impl McpTransport for FakeMcp {
        fn request(&mut self, _line: &str, _timeout: Duration) -> Result<String, McpError> {
            self.0
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| Err(McpError::Disconnected("eof".into())))
        }
        fn notify(&mut self, _line: &str) -> Result<(), McpError> {
            Ok(())
        }
    }

    win::init().unwrap();
    let fx = fixture();
    let deadline = Instant::now() + Duration::from_secs(10);
    let target = loop {
        match win::find_target("freefall-fixture") {
            Ok(t) => break t,
            Err(e) if Instant::now() > deadline => panic!("{e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    assert_eq!(target.pid, fx.pid);

    let (client_end, _brain_end) = mem_pair();
    let backends = win::backends(Some(target)).expect("win::backends");
    let mut cfg = ClientConfig::new(CLIENT_NAME);
    cfg.mode = Mode::Background;
    cfg.scope = CaptureScope::Private {
        display: 1,
        binding: target,
        name: "freefall-fixture".into(),
    };
    let mut client = Client::new(cfg, client_end, backends);

    let mut mcp_cfg = McpServerConfig::new("docs", "C:\\tools\\docs-mcp.exe");
    mcp_cfg.approved = true;
    mcp_cfg.default_permission = McpToolPermission::DenyUnlisted;
    mcp_cfg.allowed_tools.insert("lookup".into());
    mcp_cfg.read_only_tools.insert("lookup".into());
    let init = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"{MCP_PROTOCOL_VERSION}"}}}}"#);
    let list = r#"{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"lookup","description":"Docs","inputSchema":{"type":"object","required":["topic"],"properties":{"topic":{"type":"string"}}}}]}}"#.to_string();
    let lookup_res = r#"{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"Use token live68"}]}}"#.to_string();
    let conn = McpServerConnection::connect_and_discover(
        mcp_cfg,
        Box::new(FakeMcp(RefCell::new(VecDeque::from([Ok(init), Ok(list), Ok(lookup_res)])))),
    )
    .unwrap();
    let mut hub = McpHub::new();
    hub.register_connection(conn).unwrap();

    let mut ai_cfg = AiProviderConfig::new(AiProviderKind::OpenAi);
    ai_cfg.api_key = Some(ApiKey::new("sk-live-fixture-dummy-0001").unwrap());
    let voice_opts = VoiceTaskOptions {
        capture: AudioCaptureConfig {
            microphone_consent: true,
            ..Default::default()
        },
        stt: SttConfig::new(SttProviderKind::WhisperLocal),
        ai: ai_cfg,
        orchestration: OrchestrationOptions::default(),
        require_transcript_confirmation: false,
        transcript_confirmed: true,
    };

    let mut tts = win::tts::WinSapiTts::new().expect("WinSapiTts");
    let tts_cfg = TtsConfig {
        enabled: true,
        provider: TtsProviderKind::WindowsNative,
        volume: 0,
        ..Default::default()
    };

    let ai = SeqAi(RefCell::new(VecDeque::from([
        r#"{"status":"tool_calls","tool_calls":[{"id":"m1","tool":"mcp.docs.lookup","args":{"topic":"live"}}]}"#.into(),
        r#"{"status":"tool_calls","tool_calls":[
            {"id":"n1","tool":"type_text","args":{"target":"Name","text":"live68"}},
            {"id":"n2","tool":"click_element","args":{"target":"Press me"}}
        ]}"#.into(),
        r#"{"status":"completed","summary":"Typed live68 and clicked Press me on Windows fixture"}"#.into(),
    ])));

    let (voice_res, tts_res) = client.run_voice_with_tts(
        &mut FakeMic(Some(vec![1; 320])),
        &FakeStt("Look up docs, type live68 into Name, and click Press me"),
        &ai,
        &mut tts,
        Some(&mut hub),
        &voice_opts,
        &tts_cfg,
        || false,
        || false,
    );
    assert_eq!(
        voice_res.status,
        VoicePipelineStatus::Executed(OrchestrationStatus::Completed),
        "{voice_res:?}"
    );
    assert!(tts_res.spoken, "expected real SAPI5 WinSapiTts speech: {tts_res:?}");
    assert!(tts_res.spoken_text.contains("Typed live68"));
    assert!(!tts_res.spoken_text.contains("sk-live-fixture-dummy-0001"));
    assert_eq!(
        fx.out.recv_timeout(Duration::from_secs(5)).expect("fixture output"),
        "pressed name=live68"
    );

    // Closing fixture causes subsequent orchestration read_screen / capture to fail safely.
    drop(fx);
    std::thread::sleep(Duration::from_millis(200));
    let ai_after = SeqAi(RefCell::new(VecDeque::from([
        r#"{"status":"tool_calls","tool_calls":[{"id":"r1","tool":"read_screen","args":{}}]}"#.into(),
    ])));
    let lost_orch = client.run_tool_orchestration_with_mcp(
        "Read screen after exit",
        &voice_opts.ai,
        &ai_after,
        Some(&mut hub),
        &OrchestrationOptions::default(),
        || false,
    );
    assert!(
        matches!(
            lost_orch.status,
            OrchestrationStatus::TargetLost | OrchestrationStatus::Failed | OrchestrationStatus::NeedsClarification
        ),
        "{lost_orch:?}"
    );
}
