//! Windows.Graphics.Capture. Full screen (the default): one capture item for
//! the chosen monitor. Private mode (opt-in): one item per top-level window of
//! the bound app instance, composited on black; no window means no frame,
//! and a failed window capture means no frame (never a fallback to the
//! monitor). D3D11 staging readback, then JPEG through WIC.
//!
//! Capture sessions stay open between frames, so Windows keeps its yellow
//! capture border around what is being shared for the whole run: the
//! system's own live indicator, next to the client's disclosure line.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use freefall_client_core::backend::{Capture, Frame};
use freefall_client_core::privacy::{CapturePlan, TargetBinding, WindowInfo};
use freefall_client_core::protocol::DisplayInfo;
use windows::Graphics::Capture::{Direct3D11CaptureFramePool, GraphicsCaptureItem, GraphicsCaptureSession};
use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
use windows::Graphics::DirectX::DirectXPixelFormat;
use windows::Graphics::SizeInt32;
use windows::Win32::Foundation::{HMODULE, LPARAM, RECT};
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP};
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ, D3D11_MAPPED_SUBRESOURCE,
    D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING, D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext,
    ID3D11Multithread, ID3D11Texture2D,
};
use windows::Win32::Graphics::Dxgi::IDXGIDevice;
use windows::Win32::Graphics::Gdi::{EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO};
use windows::Win32::System::WinRT::Direct3D11::{CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess};
use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
use windows::Win32::UI::WindowsAndMessaging::MONITORINFOF_PRIMARY;
use windows::core::{BOOL, Interface};

use super::jpeg::Jpeg;
use super::probe;
use crate::frame::{self, Bgra, Layer};
use crate::winlist;

const FORMAT: DirectXPixelFormat = DirectXPixelFormat::B8G8R8A8UIntNormalized;
const FIRST_FRAME_WAIT: Duration = Duration::from_secs(2);

fn err(what: &'static str) -> impl Fn(windows::core::Error) -> String {
    move |e| format!("capture: {what}: {e}")
}

struct D3d {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    winrt: IDirect3DDevice,
}

impl D3d {
    fn new() -> Result<D3d, String> {
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        let mut last_err = None;
        for driver in [D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP] {
            // SAFETY: out pointers are valid for the call.
            match unsafe {
                D3D11CreateDevice(
                    None,
                    driver,
                    HMODULE::default(),
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    None,
                    D3D11_SDK_VERSION,
                    Some(&mut device),
                    None,
                    Some(&mut context),
                )
            } {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    device = None;
                    context = None;
                    last_err = Some(e);
                }
            }
        }
        if let Some(e) = last_err {
            return Err(err("D3D11 device")(e));
        }
        let device = device.ok_or("capture: no D3D11 device")?;
        let context = context.ok_or("capture: no D3D11 context")?;
        // The frame pools are free-threaded: Windows uses this device from its
        // capture thread while ours copies and maps on the immediate context.
        // The immediate context is not thread-safe on its own.
        let guard: ID3D11Multithread = context.cast().map_err(err("D3D11 multithread"))?;
        // SAFETY: a valid context; the call only sets a flag.
        let _ = unsafe { guard.SetMultithreadProtected(true) };
        let dxgi: IDXGIDevice = device.cast().map_err(err("DXGI device"))?;
        // SAFETY: a valid DXGI device.
        let winrt: IDirect3DDevice = unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi) }
            .and_then(|i| i.cast())
            .map_err(err("WinRT device"))?;
        Ok(D3d { device, context, winrt })
    }

    fn is_device_lost(&self) -> bool {
        // SAFETY: querying removal status on our live D3D11 device.
        unsafe { self.device.GetDeviceRemovedReason() }.is_err()
    }

    fn read(&self, texture: &ID3D11Texture2D, size: SizeInt32) -> Result<Bgra, String> {
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        // SAFETY: valid out pointer; the staging texture is created, copied,
        // mapped and unmapped on this thread, and read only while mapped.
        unsafe {
            texture.GetDesc(&mut desc);
            desc.Usage = D3D11_USAGE_STAGING;
            desc.BindFlags = 0;
            desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
            desc.MiscFlags = 0;
            let mut staging: Option<ID3D11Texture2D> = None;
            self.device
                .CreateTexture2D(&desc, None, Some(&mut staging))
                .map_err(err("staging texture"))?;
            let staging = staging.ok_or("capture: no staging texture")?;
            self.context.CopyResource(&staging, texture);
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .map_err(err("map"))?;
            let w = (size.Width.max(1) as u32).min(desc.Width);
            let h = (size.Height.max(1) as u32).min(desc.Height);
            let pitch = mapped.RowPitch as usize;
            let row = w as usize * 4;
            // D3D11 guarantees `pitch` bytes per row except the last, which
            // may end right after its pixels: never claim more than that.
            let img = if mapped.pData.is_null() || h == 0 || row == 0 || pitch < row {
                Err("capture: short texture readback".into())
            } else {
                let len = pitch * (h as usize - 1) + row;
                let bytes = std::slice::from_raw_parts(mapped.pData as *const u8, len);
                Bgra::from_rows(w, h, pitch, bytes)
            };
            self.context.Unmap(&staging, 0);
            img
        }
    }
}

/// One open capture: an item (monitor or window), its frame pool and session,
/// and the last frame (Windows only sends a frame when something changed).
struct Stream {
    pool: Direct3D11CaptureFramePool,
    session: GraphicsCaptureSession,
    size: SizeInt32,
    last: Option<Bgra>,
}

impl Stream {
    fn open(d3d: &D3d, item: GraphicsCaptureItem) -> Result<Stream, String> {
        let size = item.Size().map_err(err("item size"))?;
        if size.Width <= 0 || size.Height <= 0 {
            return Err("capture: zero-sized capture target".into());
        }
        let pool =
            Direct3D11CaptureFramePool::CreateFreeThreaded(&d3d.winrt, FORMAT, 2, size).map_err(err("frame pool"))?;
        let session = pool.CreateCaptureSession(&item).map_err(err("session"))?;
        session.StartCapture().map_err(err("start"))?;
        Ok(Stream {
            pool,
            session,
            size,
            last: None,
        })
    }

    /// The newest frame: drain what Windows queued, keep the last, read it
    /// back. Waits for the first frame; later, an unchanged screen reuses the
    /// previous one.
    fn latest(&mut self, d3d: &D3d) -> Result<&Bgra, String> {
        let deadline = Instant::now()
            + if self.last.is_none() {
                FIRST_FRAME_WAIT
            } else {
                Duration::ZERO
            };
        loop {
            let mut newest = None;
            while let Ok(f) = self.pool.TryGetNextFrame() {
                if let Some(old) = newest.replace(f) {
                    let _ = old.Close();
                }
            }
            if let Some(f) = newest {
                let content = f.ContentSize().map_err(err("content size"))?;
                if content.Width <= 0 || content.Height <= 0 {
                    let _ = f.Close();
                    return Err("capture: capture target minimized or zero-sized".into());
                }
                let surface = f.Surface().map_err(err("surface"))?;
                let access: IDirect3DDxgiInterfaceAccess = surface.cast().map_err(err("surface access"))?;
                // SAFETY: the surface wraps a D3D11 texture on our device.
                let texture: ID3D11Texture2D = unsafe { access.GetInterface() }.map_err(err("texture"))?;
                let img = d3d.read(&texture, content);
                let _ = f.Close();
                if content.Width != self.size.Width || content.Height != self.size.Height {
                    // The window or monitor changed size: new buffers for the next frames.
                    self.pool
                        .Recreate(&d3d.winrt, FORMAT, 2, content)
                        .map_err(err("recreate"))?;
                    self.size = content;
                }
                self.last = Some(img?);
            }
            if self.last.is_some() || Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.last
            .as_ref()
            .ok_or_else(|| "capture: Windows.Graphics.Capture sent no frame".into())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.session.Close();
        let _ = self.pool.Close();
    }
}

#[derive(Clone, Copy)]
struct Monitor {
    handle: HMONITOR,
    /// `[left, top, right, bottom]`, physical pixels.
    rect: [i32; 4],
}

unsafe extern "system" fn collect_monitor(m: HMONITOR, _: HDC, _: *mut RECT, lparam: LPARAM) -> BOOL {
    // SAFETY: lparam is the &mut Vec<(HMONITOR, bool, RECT)> passed below.
    let out = unsafe { &mut *(lparam.0 as *mut Vec<(HMONITOR, bool, RECT)>) };
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: valid monitor handle from the enumeration and a sized struct.
    if unsafe { GetMonitorInfoW(m, &mut info) }.as_bool() {
        out.push((m, info.dwFlags & MONITORINFOF_PRIMARY != 0, info.rcMonitor));
    }
    BOOL(1)
}

/// Monitors, the primary first: display 1 is the primary monitor.
fn monitors() -> Vec<Monitor> {
    let mut found: Vec<(HMONITOR, bool, RECT)> = Vec::new();
    // SAFETY: the callback only pushes into `found`, which outlives the call.
    let _ = unsafe { EnumDisplayMonitors(None, None, Some(collect_monitor), LPARAM(&mut found as *mut _ as isize)) };
    found.sort_by_key(|(_, primary, r)| (!primary, r.left, r.top));
    found
        .into_iter()
        .map(|(handle, _, r)| Monitor {
            handle,
            rect: [r.left, r.top, r.right, r.bottom],
        })
        .collect()
}

pub struct WinCapture {
    d3d: D3d,
    jpeg: Jpeg,
    monitors: Vec<Monitor>,
    /// Open streams: monitors keyed by -(display id), windows by HWND.
    streams: HashMap<isize, Stream>,
    monitor_rects: HashMap<isize, [i32; 4]>,
    /// Private mode: the bound app instance. None: full screen only.
    target: Option<TargetBinding>,
    /// Single-use unmasked Private-mode BGRA frame from the latest `grab_local`.
    /// Drained on first read or cleared on the next capture / recovery / drop.
    last_bgra: Option<(Bgra, TargetBinding)>,
}

impl Drop for WinCapture {
    fn drop(&mut self) {
        self.last_bgra = None;
        // Release WGC capture sessions and pools before dropping D3D11/COM objects.
        self.streams.clear();
    }
}

impl WinCapture {
    pub fn new(target: Option<TargetBinding>) -> Result<WinCapture, String> {
        if !GraphicsCaptureSession::IsSupported().unwrap_or(false) {
            return Err("capture: Windows.Graphics.Capture is not supported here (Windows 10 1903 or later)".into());
        }
        let monitors = monitors();
        if monitors.is_empty() {
            return Err("capture: no monitor".into());
        }
        Ok(WinCapture {
            d3d: D3d::new()?,
            jpeg: Jpeg::new()?,
            monitors,
            streams: HashMap::new(),
            monitor_rects: HashMap::new(),
            target,
            last_bgra: None,
        })
    }

    fn interop() -> Result<IGraphicsCaptureItemInterop, String> {
        windows::core::factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>().map_err(err("interop"))
    }

    fn refresh_monitors(&mut self) {
        let fresh = monitors();
        self.monitors = fresh;
        self.streams.retain(|k, _| {
            if *k >= 0 {
                return true;
            }
            let idx = (-*k as usize).wrapping_sub(1);
            match (self.monitors.get(idx), self.monitor_rects.get(k)) {
                (Some(m), Some(prev)) => m.rect == *prev,
                _ => false,
            }
        });
        self.monitor_rects.retain(|k, _| self.streams.contains_key(k));
    }

    fn recover_device_if_lost(&mut self) -> Result<bool, String> {
        if !self.d3d.is_device_lost() {
            return Ok(false);
        }
        self.last_bgra = None;
        self.streams.clear();
        self.monitor_rects.clear();
        self.d3d = D3d::new()?;
        Ok(true)
    }

    fn monitor_stream(&mut self, display: u32) -> Result<(Bgra, [i32; 4]), String> {
        let m = *self
            .monitors
            .get(display.wrapping_sub(1) as usize)
            .ok_or("capture: unknown display")?;
        let key = -(display as isize);
        for attempt in 0..2 {
            if !self.streams.contains_key(&key) {
                // SAFETY: a monitor handle from EnumDisplayMonitors.
                let item: GraphicsCaptureItem =
                    unsafe { Self::interop()?.CreateForMonitor(m.handle) }.map_err(err("monitor item"))?;
                self.streams.insert(key, Stream::open(&self.d3d, item)?);
                self.monitor_rects.insert(key, m.rect);
            }
            match self.streams.get_mut(&key).unwrap().latest(&self.d3d) {
                Ok(img) => return Ok((img.clone(), m.rect)),
                Err(e) if attempt == 0 => {
                    self.streams.remove(&key);
                    self.monitor_rects.remove(&key);
                    let _ = self.recover_device_if_lost()?;
                    if self.monitors.is_empty() {
                        return Err(e);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err("capture: monitor stream unavailable".into())
    }

    fn window_image(&mut self, hwnd: isize) -> Result<Bgra, String> {
        if !probe::is_valid_window(hwnd) || probe::is_iconic_window(hwnd) {
            self.streams.remove(&hwnd);
            return Err("capture: window closed or minimized".into());
        }
        for attempt in 0..2 {
            if !self.streams.contains_key(&hwnd) {
                // SAFETY: a top-level window handle of the bound target, checked by the caller.
                let item: GraphicsCaptureItem =
                    unsafe { Self::interop()?.CreateForWindow(probe::hwnd(hwnd)) }.map_err(err("window item"))?;
                self.streams.insert(hwnd, Stream::open(&self.d3d, item)?);
            }
            match self.streams.get_mut(&hwnd).unwrap().latest(&self.d3d) {
                Ok(img) => return Ok(img.clone()),
                Err(e) if attempt == 0 => {
                    self.streams.remove(&hwnd);
                    let _ = self.recover_device_if_lost()?;
                    if !probe::is_valid_window(hwnd) || probe::is_iconic_window(hwnd) {
                        return Err(e);
                    }
                }
                Err(e) => {
                    self.streams.remove(&hwnd);
                    return Err(e);
                }
            }
        }
        Err("capture: window stream unavailable".into())
    }

    fn encode_downscaled(&self, img: Bgra, owner: Option<TargetBinding>) -> Result<Frame, String> {
        Ok(Frame {
            jpeg: self.jpeg.encode(&img)?,
            width: img.width,
            height: img.height,
            owner,
        })
    }

    /// Capture and composite the permitted region without encoding to JPEG.
    /// In Private mode (`plan.keep.is_some()`), returns only target-owned layers
    /// verified before and after capture, composited on opaque black.
    pub(crate) fn capture_bgra(&mut self, display: u32, plan: &CapturePlan) -> Result<(Bgra, Option<TargetBinding>), String> {
        self.refresh_monitors();
        let Some(keep) = &plan.keep else {
            // Full screen: the monitor, cropped to the plan's region.
            let (img, rect) = self.monitor_stream(display)?;
            let img = frame::crop(&img, [rect[0] as f64, rect[1] as f64], plan.region)?;
            return Ok((frame::downscale(img, frame::MAX_WIDTH), None));
        };
        // Private mode: only the bound instance's own windows, each from its
        // own capture item. Anything missing fails closed.
        let target = self.target.ok_or("capture: Private mode without a bound target")?;
        let windows = probe::windows();
        let order = winlist::paint_order(&windows, target);
        let mut wanted: Vec<(isize, [f64; 4], [f64; 4])> = Vec::new();
        for (hwnd, rect) in order {
            // The app the window belongs to (a Store app frame: the app, not the frame host).
            let (pid, _) = probe::owner_of(probe::hwnd(hwnd));
            if pid != target.pid || probe::start_time(pid) != Some(target.start_time) {
                return Err("capture: a window changed owner".into());
            }
            for k in keep {
                if let Some(part) = intersect(rect, *k) {
                    wanted.push((hwnd, rect, part));
                }
            }
        }
        if wanted.is_empty() {
            return Err("capture: no window of the target app on screen".into());
        }
        // Close streams of windows that are gone; the monitor streams stay.
        let live: Vec<isize> = wanted.iter().map(|(h, _, _)| *h).collect();
        self.streams.retain(|k, _| *k < 0 || live.contains(k));
        let mut images: Vec<(Bgra, [f64; 4], [f64; 4])> = Vec::new();
        for (hwnd, rect, part) in wanted {
            let Ok(img) = self.window_image(hwnd) else {
                continue; // closed/minimized mid-grab: check remaining windows, fail closed if none
            };
            // Checked again after the read: a Store frame can be handed to
            // another app between the check above and the capture. Its pixels
            // are dropped, never composited.
            let (pid, _) = probe::owner_of(probe::hwnd(hwnd));
            if pid != target.pid || probe::start_time(pid) != Some(target.start_time) {
                self.streams.remove(&hwnd);
                continue;
            }
            images.push((img, rect, part));
        }
        if images.is_empty() {
            return Err("capture: no window of the target app on screen".into());
        }
        let layers: Vec<Layer> = images
            .iter()
            .map(|(image, rect, part)| Layer {
                image,
                origin: [rect[0], rect[1]],
                keep: *part,
            })
            .collect();
        let img = frame::composite(plan.region, &layers);
        Ok((frame::downscale(img, frame::MAX_WIDTH), Some(target)))
    }

    /// Capture the verified Private-mode BGRA composite for local OCR sanitization.
    /// Fails closed on FullScreen plans, missing target bindings, or ownership changes.
    pub(crate) fn capture_private_bgra(
        &mut self,
        display: u32,
        plan: &CapturePlan,
        expected: TargetBinding,
    ) -> Result<Bgra, String> {
        if plan.keep.is_none() {
            return Err("capture: Private mode capture plan required for scoped OCR".into());
        }
        if self.target != Some(expected) {
            return Err("capture: bound target mismatch".into());
        }
        let (img, owner) = self.capture_bgra(display, plan)?;
        if owner != Some(expected) || probe::start_time(expected.pid) != Some(expected.start_time) {
            return Err("capture: target ownership verification failed".into());
        }
        Ok(img)
    }
}

fn intersect(a: [f64; 4], b: [f64; 4]) -> Option<[f64; 4]> {
    let x1 = a[0].max(b[0]);
    let y1 = a[1].max(b[1]);
    let x2 = (a[0] + a[2]).min(b[0] + b[2]);
    let y2 = (a[1] + a[3]).min(b[1] + b[3]);
    (x2 > x1 && y2 > y1).then_some([x1, y1, x2 - x1, y2 - y1])
}

impl Capture for WinCapture {
    fn displays(&self) -> Vec<DisplayInfo> {
        // Per-monitor DPI aware: points are physical pixels on Windows.
        monitors()
            .into_iter()
            .enumerate()
            .map(|(i, m)| DisplayInfo {
                id: i as u32 + 1,
                width_pt: (m.rect[2] - m.rect[0]) as f64,
                height_pt: (m.rect[3] - m.rect[1]) as f64,
                scale: 1.0,
                origin: [m.rect[0] as f64, m.rect[1] as f64],
            })
            .collect()
    }

    fn display_bounds(&self, display: u32) -> Option<[f64; 4]> {
        let list = monitors();
        let m = list.get(display.checked_sub(1)? as usize)?;
        Some([
            m.rect[0] as f64,
            m.rect[1] as f64,
            (m.rect[2] - m.rect[0]) as f64,
            (m.rect[3] - m.rect[1]) as f64,
        ])
    }

    fn windows(&self) -> Vec<WindowInfo> {
        probe::windows().into_iter().map(|(_, w)| w).collect()
    }

    fn grab(&mut self, display: u32, plan: &CapturePlan) -> Result<Frame, String> {
        self.last_bgra = None;
        let (img, owner) = self.capture_bgra(display, plan)?;
        self.encode_downscaled(img, owner)
    }

    fn grab_local(&mut self, display: u32, plan: &CapturePlan) -> Result<Frame, String> {
        self.last_bgra = None;
        let (img, owner) = self.capture_bgra(display, plan)?;
        let width = img.width;
        let height = img.height;
        if let Some(bound) = owner {
            self.last_bgra = Some((img, bound));
        }
        Ok(Frame {
            jpeg: Vec::new(),
            width,
            height,
            owner,
        })
    }

    fn take_last_bgra(&mut self) -> Option<(Vec<u8>, u32, u32, Option<TargetBinding>)> {
        self.last_bgra
            .take()
            .map(|(img, owner)| (img.data, img.width, img.height, Some(owner)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

    #[test]
    fn monitors_match_primary_desktop_metrics_and_d3d_initializes() {
        crate::win::init().ok();
        let d3d = D3d::new().expect("D3D11 hardware or WARP device");
        assert!(!d3d.is_device_lost());
        let list = monitors();
        assert!(!list.is_empty(), "at least one monitor present");
        let primary = list[0];
        let pw = primary.rect[2] - primary.rect[0];
        let ph = primary.rect[3] - primary.rect[1];
        // SAFETY: plain read-only system metrics check.
        let (sx, sy) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
        assert_eq!((pw, ph), (sx, sy), "DPI-aware primary monitor matches desktop size");
    }

    #[test]
    fn private_ocr_capture_rejects_fullscreen_and_wrong_target() {
        crate::win::init().ok();
        let mut cap = WinCapture::new(None).expect("WinCapture::new(None)");
        let expected = TargetBinding {
            pid: 4242,
            start_time: 999,
        };
        let fullscreen = CapturePlan {
            region: [0.0, 0.0, 100.0, 100.0],
            keep: None,
            windows: None,
        };
        assert!(cap.capture_private_bgra(1, &fullscreen, expected).is_err());

        let private = CapturePlan {
            region: [0.0, 0.0, 100.0, 100.0],
            keep: Some(vec![[0.0, 0.0, 100.0, 100.0]]),
            windows: Some(1),
        };
        assert!(cap.capture_private_bgra(1, &private, expected).is_err());
    }
}
