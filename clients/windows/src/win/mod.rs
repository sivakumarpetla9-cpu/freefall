//! The real Windows backends. Compiled on Windows only; every decision they
//! make lives in the OS-neutral modules next to this one, tested on any OS.

pub mod audio;
pub mod ax;
pub mod capture;
pub mod cred;
pub mod input;
pub mod jpeg;
pub mod launch;
pub mod monitor;
pub mod ocr;
pub mod probe;
pub mod tts;

use std::sync::OnceLock;

use freefall_client_core::backend::Backends;
use freefall_client_core::privacy::TargetBinding;
use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx};
use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize};
use windows::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext};

use crate::winlist;

static MTA_ANCHOR: OnceLock<()> = OnceLock::new();

fn ensure_winrt_mta_anchor() {
    // Keep one process-lifetime WinRT/COM MTA thread parked so Windows Runtime
    // activation caches (e.g. GraphicsCaptureSession) are never torn down
    // between short-lived worker/test threads exiting.
    MTA_ANCHOR.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("freefall-mta-anchor".into())
            .spawn(move || {
                // SAFETY: initializes WinRT + COM MTA on this dedicated background thread.
                unsafe {
                    let _ = RoInitialize(RO_INIT_MULTITHREADED);
                    let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
                }
                let _ = tx.send(());
                loop {
                    std::thread::park();
                }
            });
        let _ = rx.recv();
    });
}

/// Once per process (and safe on each session/test thread): per-monitor DPI
/// awareness (every coordinate is a physical pixel) and a WinRT + COM MTA apartment.
pub fn init() -> Result<(), String> {
    ensure_winrt_mta_anchor();
    // SAFETY: process-wide DPI setting and per-thread COM/WinRT MTA init.
    unsafe {
        // Fails when already set (by a manifest or earlier call): fine either way.
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        if let Err(e) = RoInitialize(RO_INIT_MULTITHREADED)
            && e.code() != RPC_E_CHANGED_MODE
        {
            return Err(format!("WinRT: {e}"));
        }
        let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        if hr.is_err() && hr != RPC_E_CHANGED_MODE {
            return Err(format!("COM: {}", windows::core::Error::from(hr)));
        }
    }
    Ok(())
}

/// The app instance for `--private NAME`: the process of the topmost visible
/// window whose executable is NAME.exe.
pub fn find_target(name: &str) -> Result<TargetBinding, String> {
    winlist::find_target(&probe::windows(), name, &probe::image_path)
}

/// Capture, UI Automation, input and the process probe. `target` is the
/// bound instance in Private mode; None for full screen.
pub fn backends(target: Option<TargetBinding>) -> Result<Backends, String> {
    Ok(Backends {
        capture: Box::new(capture::WinCapture::new(target)?),
        ax: Box::new(ax::WinAx::new()?),
        input: Box::new(input::WinInput::default()),
        probe: Box::new(probe::WinProbe),
    })
}
