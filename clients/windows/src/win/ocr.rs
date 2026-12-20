//! Native Windows OCR via `Windows.Media.Ocr.OcrEngine` plus Stage 5.1b
//! privacy-safe Private-mode integration (`ScopedOcr`).
//!
//! Stage 5.1b scope: locally combines verified Private-mode BGRA capture
//! (`win::capture::WinCapture::capture_private_bgra`), strict target-owned UIA
//! password discovery (`win::ax::WinAx::password_rects_strict`), separate
//! black-masked sanitization (`frame::mask_rects_black`), and reusable
//! `WinOcr` recognition without sending OCR output over WebSocket, touching
//! protocol schemas, or leaking recognized text in logs/errors.

use freefall_client_core::backend::{Accessibility, Capture};
use freefall_client_core::privacy::{self, CapturePlan, OcrObservation, OcrSpanKind, ScreenState, TargetBinding};
use freefall_client_core::transport::Transport;
use freefall_client_core::Client;
use windows::Globalization::Language;
use windows::Graphics::Imaging::{BitmapAlphaMode, BitmapBufferAccessMode, BitmapPixelFormat, SoftwareBitmap};
use windows::Media::Ocr::{OcrEngine, OcrResult};
use windows::Win32::System::WinRT::IMemoryBufferByteAccess;
use windows::core::{HSTRING, Interface};

use super::ax::WinAx;
use super::capture::WinCapture;
use super::probe;
use crate::frame::{self, Bgra};

pub const OCR_SOURCE: &str = "ocr";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcrKind {
    Line,
    Word,
}

impl OcrKind {
    pub fn to_core_kind(self) -> OcrSpanKind {
        match self {
            OcrKind::Line => OcrSpanKind::Line,
            OcrKind::Word => OcrSpanKind::Word,
        }
    }
}

/// One recognized line or word in frame-pixel coordinates.
///
/// `Windows.Media.Ocr` does not expose per-word or per-line numeric
/// confidence scores, so `confidence` stays `None`.
#[derive(Debug, Clone, PartialEq)]
pub struct OcrItem {
    pub text: String,
    /// Bounding rectangle `[x, y, w, h]` in pixels of the input BGRA image.
    pub rect: [i64; 4],
    pub confidence: Option<f32>,
    pub source: &'static str,
    pub kind: OcrKind,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OcrOutput {
    pub language: String,
    pub text_angle: Option<f64>,
    pub text: String,
    pub items: Vec<OcrItem>,
}

fn err(what: &'static str) -> impl Fn(windows::core::Error) -> String {
    move |e| format!("ocr: {what}: {e}")
}

/// Clamp a WinRT float `Rect` into `[x, y, w, h]` pixels within `[0..frame[0], 0..frame[1]]`.
pub fn rect_to_pixels(x: f32, y: f32, w: f32, h: f32, frame: [u32; 2]) -> Option<[i64; 4]> {
    if !(x.is_finite() && y.is_finite() && w.is_finite() && h.is_finite()) || w <= 0.0 || h <= 0.0 {
        return None;
    }
    let fw = frame[0] as f64;
    let fh = frame[1] as f64;
    let x0 = (x as f64).floor().clamp(0.0, fw);
    let y0 = (y as f64).floor().clamp(0.0, fh);
    let x1 = ((x as f64) + (w as f64)).ceil().clamp(0.0, fw);
    let y1 = ((y as f64) + (h as f64)).ceil().clamp(0.0, fh);
    let rw = (x1 - x0) as i64;
    let rh = (y1 - y0) as i64;
    (rw > 0 && rh > 0).then_some([x0 as i64, y0 as i64, rw, rh])
}

/// Bounding rectangle enclosing every non-empty `[x, y, w, h]` in `rects`.
pub fn union_rect(rects: &[[i64; 4]]) -> Option<[i64; 4]> {
    let mut it = rects.iter().filter(|r| r[2] > 0 && r[3] > 0);
    let first = *it.next()?;
    let (mut x0, mut y0, mut x1, mut y1) = (first[0], first[1], first[0] + first[2], first[1] + first[3]);
    for r in it {
        x0 = x0.min(r[0]);
        y0 = y0.min(r[1]);
        x1 = x1.max(r[0] + r[2]);
        y1 = y1.max(r[1] + r[3]);
    }
    Some([x0, y0, x1 - x0, y1 - y0])
}

/// Reusable Windows Runtime OCR engine bound to one recognizer language.
pub struct WinOcr {
    engine: OcrEngine,
    language: String,
    max_dimension: u32,
}

impl WinOcr {
    /// Ensure WinRT MTA initialization and list installed OCR language tags.
    pub fn available_languages() -> Result<Vec<String>, String> {
        super::init()?;
        let langs = OcrEngine::AvailableRecognizerLanguages().map_err(err("available languages"))?;
        let count = langs.Size().map_err(err("available languages size"))?;
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count {
            let lang = langs.GetAt(i).map_err(err("available language"))?;
            let tag = lang.LanguageTag().map_err(err("language tag"))?;
            out.push(tag.to_string());
        }
        Ok(out)
    }

    /// Create an engine from the user's Windows profile languages (falling back
    /// cleanly to the first installed language when profile match returns none).
    pub fn new() -> Result<WinOcr, String> {
        super::init()?;
        let engine = match OcrEngine::TryCreateFromUserProfileLanguages() {
            Ok(e) => e,
            Err(profile_err) => {
                let langs = OcrEngine::AvailableRecognizerLanguages().map_err(err("available languages"))?;
                if langs.Size().map_err(err("available languages size"))? == 0 {
                    return Err(format!("ocr: no recognizer language installed ({profile_err})"));
                }
                let first = langs.GetAt(0).map_err(err("first language"))?;
                OcrEngine::TryCreateFromLanguage(&first).map_err(err("create from fallback language"))?
            }
        };
        Self::from_engine(engine)
    }

    /// Create an engine for an explicit BCP-47 language tag (e.g. `"en-US"`).
    pub fn with_language(tag: &str) -> Result<WinOcr, String> {
        super::init()?;
        let trimmed = tag.trim();
        if trimmed.is_empty() {
            return Err("ocr: empty language tag".into());
        }
        let lang = Language::CreateLanguage(&HSTRING::from(trimmed)).map_err(err("language"))?;
        if !OcrEngine::IsLanguageSupported(&lang).map_err(err("is language supported"))? {
            return Err(format!("ocr: language {trimmed:?} is not supported or installed"));
        }
        let engine = OcrEngine::TryCreateFromLanguage(&lang).map_err(err("create from language"))?;
        Self::from_engine(engine)
    }

    fn from_engine(engine: OcrEngine) -> Result<WinOcr, String> {
        let language = engine
            .RecognizerLanguage()
            .and_then(|l| l.LanguageTag())
            .map_err(err("recognizer language"))?
            .to_string();
        let max_dimension = OcrEngine::MaxImageDimension().map_err(err("max image dimension"))?;
        if max_dimension == 0 {
            return Err("ocr: OcrEngine reported max dimension 0".into());
        }
        Ok(WinOcr {
            engine,
            language,
            max_dimension,
        })
    }

    pub fn language(&self) -> &str {
        &self.language
    }

    pub fn max_dimension(&self) -> u32 {
        self.max_dimension
    }

    pub fn recognize_bgra(&self, frame: &Bgra) -> Result<OcrOutput, String> {
        self.recognize_bytes(frame.width, frame.height, &frame.data)
    }

    /// Run `OcrEngine::RecognizeAsync` on a packed 8-bit BGRA byte slice.
    pub fn recognize_bytes(&self, width: u32, height: u32, bgra: &[u8]) -> Result<OcrOutput, String> {
        if width == 0 || height == 0 || bgra.is_empty() {
            return Err("ocr: empty frame".into());
        }
        if width > self.max_dimension || height > self.max_dimension {
            return Err(format!(
                "ocr: frame {width}x{height} exceeds OcrEngine::MaxImageDimension ({})",
                self.max_dimension
            ));
        }
        let row_bytes = (width as usize)
            .checked_mul(4)
            .ok_or_else(|| "ocr: row byte count overflow".to_string())?;
        let expected = row_bytes
            .checked_mul(height as usize)
            .ok_or_else(|| "ocr: image byte count overflow".to_string())?;
        if bgra.len() != expected {
            return Err(format!(
                "ocr: invalid BGRA buffer length {} for {width}x{height} (expected {expected})",
                bgra.len()
            ));
        }
        let w_i32 = i32::try_from(width).map_err(|_| "ocr: width exceeds i32".to_string())?;
        let h_i32 = i32::try_from(height).map_err(|_| "ocr: height exceeds i32".to_string())?;

        // Ensure this thread stays WinRT/COM initialized if `WinOcr` is moved across threads.
        super::init()?;
        let bitmap = SoftwareBitmap::CreateWithAlpha(BitmapPixelFormat::Bgra8, w_i32, h_i32, BitmapAlphaMode::Ignore)
            .map_err(err("create bitmap"))?;
        copy_bgra_to_bitmap(&bitmap, width, height, row_bytes, bgra)?;

        let result: OcrResult = self
            .engine
            .RecognizeAsync(&bitmap)
            .map_err(err("recognize async"))?
            .join()
            .map_err(err("recognize join"))?;
        extract_output(&self.language, &result, [width, height])
    }
}

fn copy_bgra_to_bitmap(
    bitmap: &SoftwareBitmap,
    width: u32,
    height: u32,
    row_bytes: usize,
    bgra: &[u8],
) -> Result<(), String> {
    let buffer = bitmap
        .LockBuffer(BitmapBufferAccessMode::Write)
        .map_err(err("lock buffer"))?;
    let plane = buffer.GetPlaneDescription(0).map_err(err("plane description"))?;
    let start = usize::try_from(plane.StartIndex).map_err(|_| "ocr: negative plane start index".to_string())?;
    let stride = usize::try_from(plane.Stride).map_err(|_| "ocr: negative plane stride".to_string())?;
    if plane.Width as u32 != width || plane.Height as u32 != height || stride < row_bytes {
        return Err("ocr: unexpected SoftwareBitmap plane layout".into());
    }
    let required = start
        .checked_add(
            stride
                .checked_mul((height as usize).saturating_sub(1))
                .and_then(|n| n.checked_add(row_bytes))
                .ok_or_else(|| "ocr: target buffer size overflow".to_string())?,
        )
        .ok_or_else(|| "ocr: target buffer offset overflow".to_string())?;

    let reference = buffer.CreateReference().map_err(err("buffer reference"))?;
    let access: IMemoryBufferByteAccess = reference.cast().map_err(err("buffer byte access"))?;
    let mut dst_ptr = std::ptr::null_mut();
    let mut dst_cap = 0u32;
    // SAFETY: `reference` holds the SoftwareBitmap lock open until dropped below.
    unsafe { access.GetBuffer(&mut dst_ptr, &mut dst_cap) }.map_err(err("get buffer"))?;
    if dst_ptr.is_null() || (dst_cap as usize) < required {
        return Err("ocr: SoftwareBitmap buffer smaller than expected".into());
    }
    // SAFETY: `dst_ptr..dst_ptr + required` is writable and disjoint from `bgra`.
    unsafe {
        let dst = std::slice::from_raw_parts_mut(dst_ptr, dst_cap as usize);
        if start == 0 && stride == row_bytes {
            dst[..bgra.len()].copy_from_slice(bgra);
        } else {
            for y in 0..height as usize {
                let s0 = y * row_bytes;
                let d0 = start + y * stride;
                dst[d0..d0 + row_bytes].copy_from_slice(&bgra[s0..s0 + row_bytes]);
            }
        }
    }
    Ok(())
}

fn extract_output(language: &str, result: &OcrResult, frame: [u32; 2]) -> Result<OcrOutput, String> {
    let text_angle = result.TextAngle().ok().and_then(|r| r.Value().ok());
    let text = result.Text().map_err(err("result text"))?.to_string();
    let lines = result.Lines().map_err(err("result lines"))?;
    let line_count = lines.Size().map_err(err("lines size"))?;
    let mut items = Vec::new();
    for i in 0..line_count {
        let line = lines.GetAt(i).map_err(err("get line"))?;
        let line_text = line.Text().map_err(err("line text"))?.to_string();
        let words = line.Words().map_err(err("line words"))?;
        let word_count = words.Size().map_err(err("words size"))?;
        let mut word_items = Vec::with_capacity(word_count as usize);
        let mut word_rects = Vec::with_capacity(word_count as usize);
        for j in 0..word_count {
            let word = words.GetAt(j).map_err(err("get word"))?;
            let word_text = word.Text().map_err(err("word text"))?.to_string();
            let rect = word.BoundingRect().map_err(err("word rect"))?;
            if let Some(px) = rect_to_pixels(rect.X, rect.Y, rect.Width, rect.Height, frame) {
                word_rects.push(px);
                word_items.push(OcrItem {
                    text: word_text,
                    rect: px,
                    confidence: None,
                    source: OCR_SOURCE,
                    kind: OcrKind::Word,
                });
            }
        }
        if let Some(line_rect) = union_rect(&word_rects) {
            items.push(OcrItem {
                text: line_text,
                rect: line_rect,
                confidence: None,
                source: OCR_SOURCE,
                kind: OcrKind::Line,
            });
        }
        items.extend(word_items);
    }
    Ok(OcrOutput {
        language: language.to_string(),
        text_angle,
        text,
        items,
    })
}

/// One locally normalized OCR result bound to a verified Private-mode target.
#[derive(Debug, Clone, PartialEq)]
pub struct NormalizedOcrItem {
    pub text: String,
    /// Bounding rectangle `[x, y, w, h]` in pixels of the captured frame.
    pub rect_px: [i64; 4],
    /// Center coordinate `[cx, cy]` in pixels of the captured frame.
    pub center_px: [i64; 2],
    /// Normalized `[x, y, w, h]` over a `0..=1000` coordinate grid.
    pub rect_norm1000: [i64; 4],
    pub confidence: Option<f32>,
    pub source: &'static str,
    pub kind: OcrKind,
    pub owner: TargetBinding,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScopedOcrResult {
    pub frame: [u32; 2],
    pub region: [f64; 4],
    pub owner: TargetBinding,
    pub language: String,
    pub text_angle: Option<f64>,
    pub masked_regions: usize,
    pub items: Vec<NormalizedOcrItem>,
}

impl ScopedOcrResult {
    /// Convert local normalized OCR items into the core non-actionable
    /// [`privacy::OcrObservation`] collection.
    pub fn to_core_observations(&self) -> Vec<OcrObservation> {
        self.items
            .iter()
            .map(|item| OcrObservation {
                text: item.text.clone(),
                rect_px: item.rect_px,
                center_px: item.center_px,
                rect_norm1000: item.rect_norm1000,
                confidence: item.confidence,
                source: item.source.to_string(),
                kind: item.kind.to_core_kind(),
                owner: item.owner,
            })
            .collect()
    }
}

/// Convert frame-pixel `[x, y, w, h]` into `[x, y, w, h]` on a `0..=1000` grid.
pub fn rect_to_norm1000(rect_px: [i64; 4], frame: [u32; 2]) -> [i64; 4] {
    let fw = frame[0].max(1) as i64;
    let fh = frame[1].max(1) as i64;
    [
        (rect_px[0] * 1000 / fw).clamp(0, 1000),
        (rect_px[1] * 1000 / fh).clamp(0, 1000),
        (rect_px[2] * 1000 / fw).clamp(0, 1000),
        (rect_px[3] * 1000 / fh).clamp(0, 1000),
    ]
}

/// Privacy-safe OCR integration wrapper over a reused `WinOcr` instance.
pub struct ScopedOcr {
    ocr: WinOcr,
}

impl ScopedOcr {
    pub fn new() -> Result<ScopedOcr, String> {
        Ok(ScopedOcr { ocr: WinOcr::new()? })
    }

    pub fn with_ocr(ocr: WinOcr) -> ScopedOcr {
        ScopedOcr { ocr }
    }

    pub fn engine(&self) -> &WinOcr {
        &self.ocr
    }

    /// Mask `password_rects` on a separate copy of `raw` and run `WinOcr`
    /// locally. Fails closed if ownership is unverified, dimensions/region are
    /// invalid, or UIA password discovery reported an error.
    pub fn recognize_private_frame(
        &self,
        raw: &Bgra,
        owner: Option<TargetBinding>,
        target: TargetBinding,
        region: [f64; 4],
        password_rects: Result<&[[i64; 4]], &str>,
    ) -> Result<ScopedOcrResult, String> {
        if raw.width == 0 || raw.height == 0 {
            return Err("ocr: empty captured frame".into());
        }
        if !region.iter().all(|v| v.is_finite()) || region[2] <= 0.0 || region[3] <= 0.0 {
            return Err("ocr: invalid capture region".into());
        }
        if owner != Some(target) {
            return Err("ocr: unverified or mismatched target owner; skipping OCR".into());
        }
        let rects = match password_rects {
            Ok(r) => r,
            Err(_) => return Err("ocr: password discovery failed or incomplete; skipping OCR fail-closed".into()),
        };

        let sanitized = frame::mask_rects_black(raw, rects);
        let raw_out = self.ocr.recognize_bgra(&sanitized)?;
        let frame_size = [raw.width, raw.height];
        let items = raw_out
            .items
            .into_iter()
            .map(|item| NormalizedOcrItem {
                center_px: [item.rect[0] + item.rect[2] / 2, item.rect[1] + item.rect[3] / 2],
                rect_norm1000: rect_to_norm1000(item.rect, frame_size),
                text: item.text,
                rect_px: item.rect,
                confidence: None,
                source: OCR_SOURCE,
                kind: item.kind,
                owner: target,
            })
            .collect();

        Ok(ScopedOcrResult {
            frame: frame_size,
            region,
            owner: target,
            language: raw_out.language,
            text_angle: raw_out.text_angle,
            masked_regions: rects.len(),
            items,
        })
    }

    /// Capture one verified Private-mode frame, collect strict UIA password
    /// rectangles for `target`, mask a separate OCR buffer, and return both
    /// the untouched `raw` frame and local normalized OCR results.
    pub fn capture_and_recognize(
        &self,
        capture: &mut WinCapture,
        ax: &WinAx,
        target: TargetBinding,
        display: u32,
        plan: &CapturePlan,
    ) -> Result<(Bgra, ScopedOcrResult), String> {
        let raw = capture.capture_private_bgra(display, plan, target)?;
        let password_rects = ax.password_rects_strict(target, plan.region, [raw.width, raw.height]);
        if probe::start_time(target.pid) != Some(target.start_time) {
            return Err("ocr: target exited before sanitization; skipping OCR fail-closed".into());
        }
        let result = self.recognize_private_frame(
            &raw,
            Some(target),
            target,
            plan.region,
            password_rects.as_deref().map_err(|_| "uia incomplete"),
        )?;
        Ok((raw, result))
    }

    /// Capture one verified Private-mode frame, gather target-owned UIA nodes
    /// plus strict password masks, run sanitized OCR, and build a unified
    /// [`privacy::ScreenState`] keeping `#N` UIA actions separate from OCR.
    pub fn capture_screen_state(
        &self,
        capture: &mut WinCapture,
        ax: &mut WinAx,
        target: TargetBinding,
        display: u32,
        plan: &CapturePlan,
    ) -> Result<(Bgra, ScreenState), String> {
        let raw = capture.capture_private_bgra(display, plan, target)?;
        let frame_size = [raw.width, raw.height];
        let tree = ax.tree(target, plan.region, frame_size)?;
        let password_rects = ax.password_rects_strict(target, plan.region, frame_size);
        if probe::start_time(target.pid) != Some(target.start_time) {
            return Err("ocr: target exited before unified screen construction".into());
        }
        let ocr_res = self.recognize_private_frame(
            &raw,
            Some(target),
            target,
            plan.region,
            password_rects.as_deref().map_err(|_| "uia incomplete"),
        )?;
        let state = ScreenState::private(
            None,
            display,
            target,
            plan.region,
            frame_size,
            &tree,
            ocr_res.to_core_observations(),
        )?;
        Ok((raw, state))
    }

    /// Capture a sanitized Private-mode OCR pass for the latest `Client`
    /// snapshot (`frame_seq`) and attach local `OcrObservation`s without
    /// exposing anything over WebSocket. Fails closed if scope/password check fails.
    pub fn attach_private_ocr<T: Transport>(
        &self,
        client: &mut Client<T>,
        capture: &mut WinCapture,
        ax: &WinAx,
    ) -> Result<usize, String> {
        let (target, display, seq) = {
            let state = client
                .screen_state()
                .ok_or_else(|| "ocr: no captured screen state".to_string())?;
            let target = state
                .owner
                .ok_or_else(|| "ocr: Private mode target required".to_string())?;
            let seq = state
                .frame_seq
                .ok_or_else(|| "ocr: missing frame_seq on ScreenState".to_string())?;
            (target, state.display, seq)
        };
        let bounds = capture
            .display_bounds(display)
            .ok_or_else(|| "ocr: unknown display bounds".to_string())?;
        let plan = privacy::plan_capture(&client.cfg.scope, bounds, &capture.windows())
            .map_err(|r| format!("ocr: capture plan refused: {r:?}"))?;
        let (_, result) = self.capture_and_recognize(capture, ax, target, display, &plan)?;
        let obs = result.to_core_observations();
        let count = obs.len();
        client.attach_local_ocr(seq, obs)?;
        Ok(count)
    }

    /// Run sanitized Private-mode OCR using the single-use BGRA buffer and UIA
    /// backend already held by `Client` (avoiding duplicate WGC capture and WinAx
    /// construction). Fails closed if scope, ownership, dimensions, liveness, or
    /// strict password discovery fails.
    pub fn attach_private_ocr_shared<T: Transport>(&self, client: &mut Client<T>) -> Result<usize, String> {
        let (target, seq, region, frame_size) = {
            let state = client
                .screen_state()
                .ok_or_else(|| "ocr: no captured screen state".to_string())?;
            let target = state
                .owner
                .ok_or_else(|| "ocr: Private mode target required".to_string())?;
            let seq = state
                .frame_seq
                .ok_or_else(|| "ocr: missing frame_seq on ScreenState".to_string())?;
            (target, seq, state.region, state.frame)
        };
        if !matches!(
            client.cfg.scope,
            freefall_client_core::privacy::CaptureScope::Private { binding, .. } if binding == target
        ) {
            let _ = client.take_last_capture_bgra();
            return Err("ocr: capture plan refused: scope target mismatch".into());
        }
        let (data, width, height, frame_owner) = client
            .take_last_capture_bgra()
            .ok_or_else(|| "ocr: no captured frame buffer available".to_string())?;
        if width != frame_size[0] || height != frame_size[1] {
            return Err("ocr: captured frame dimensions do not match ScreenState".into());
        }
        let password_rects = client.password_rects_strict(target, region, frame_size);
        if !client.is_target_alive(target) {
            return Err("ocr: target exited before sanitization; skipping OCR fail-closed".into());
        }
        let raw = Bgra { data, width, height };
        let result = self.recognize_private_frame(
            &raw,
            frame_owner,
            target,
            region,
            password_rects.as_deref().map_err(|_| "uia incomplete"),
        )?;
        let obs = result.to_core_observations();
        let count = obs.len();
        client.attach_local_ocr(seq, obs)?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::COLORREF;
    use windows::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CLIP_DEFAULT_PRECIS, CreateCompatibleDC, CreateDIBSection, CreateFontW,
        DIB_RGB_COLORS, DEFAULT_CHARSET, DEFAULT_PITCH, DEFAULT_QUALITY, DeleteDC, DeleteObject, FF_SWISS,
        FW_NORMAL, OUT_DEFAULT_PRECIS, SelectObject, SetBkColor, SetTextColor, TextOutW,
    };
    use windows::core::w;

    /// Render crisp black lines on a white 32-bit BGRA bitmap at arbitrary positions.
    fn render_lines_bgra(width: u32, height: u32, entries: &[(&str, i32, i32)]) -> Bgra {
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                // Negative height gives top-down BGRA rows matching `frame::Bgra`.
                biHeight: -(height as i32),
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: self-contained memory DC and top-down DIB owned and freed within this scope.
        unsafe {
            let hdc = CreateCompatibleDC(None);
            assert!(!hdc.is_invalid(), "CreateCompatibleDC failed");
            let mut bits = std::ptr::null_mut();
            let dib = CreateDIBSection(Some(hdc), &bmi, DIB_RGB_COLORS, &mut bits, None, 0).expect("CreateDIBSection");
            let old_bmp = SelectObject(hdc, dib.into());
            let byte_len = width as usize * height as usize * 4;
            let buf = std::slice::from_raw_parts_mut(bits as *mut u8, byte_len);
            buf.fill(255); // solid white opaque background

            let font = CreateFontW(
                32,
                0,
                0,
                0,
                FW_NORMAL.0 as i32,
                0,
                0,
                0,
                DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                DEFAULT_QUALITY,
                (FF_SWISS.0 | DEFAULT_PITCH.0) as u32,
                w!("Segoe UI"),
            );
            let old_font = SelectObject(hdc, font.into());
            SetBkColor(hdc, COLORREF(0x00FF_FFFF));
            SetTextColor(hdc, COLORREF(0x0000_0000));
            for &(text, x, y) in entries {
                let wide: Vec<u16> = text.encode_utf16().collect();
                let ok = TextOutW(hdc, x, y, &wide).as_bool();
                assert!(ok, "TextOutW failed");
            }

            let mut data = buf.to_vec();
            for px in data.chunks_exact_mut(4) {
                px[3] = 255;
            }
            SelectObject(hdc, old_font);
            let _ = DeleteObject(font.into());
            SelectObject(hdc, old_bmp);
            let _ = DeleteObject(dib.into());
            let _ = DeleteDC(hdc);
            Bgra { width, height, data }
        }
    }

    fn render_text_bgra(width: u32, height: u32, text: &str, x: i32, y: i32) -> Bgra {
        render_lines_bgra(width, height, &[(text, x, y)])
    }

    #[test]
    fn rect_conversion_and_line_union_handle_bounds_and_invalid_floats() {
        assert_eq!(rect_to_pixels(10.2, 20.8, 40.1, 15.1, [200, 100]), Some([10, 20, 41, 16]));
        assert_eq!(rect_to_pixels(-5.0, -2.0, 20.0, 10.0, [100, 50]), Some([0, 0, 15, 8]));
        assert_eq!(rect_to_pixels(90.0, 40.0, 30.0, 20.0, [100, 50]), Some([90, 40, 10, 10]));
        assert_eq!(rect_to_pixels(10.0, 10.0, 0.0, 10.0, [100, 100]), None);
        assert_eq!(rect_to_pixels(f32::NAN, 10.0, 20.0, 10.0, [100, 100]), None);
        assert_eq!(
            union_rect(&[[10, 20, 30, 10], [50, 18, 20, 14]]),
            Some([10, 18, 60, 14])
        );
        assert_eq!(union_rect(&[[0, 0, 0, 10]]), None);
    }

    #[test]
    fn engine_initializes_lists_languages_and_rejects_bad_inputs() {
        let langs = WinOcr::available_languages().expect("available OCR languages");
        assert!(!langs.is_empty(), "expected at least one installed Windows OCR language");
        let ocr = WinOcr::new().expect("WinOcr::new");
        assert!(!ocr.language().is_empty());
        assert!(ocr.max_dimension() >= 1024);

        let first_lang = WinOcr::with_language(&langs[0]).expect("WinOcr::with_language");
        assert_eq!(first_lang.language(), langs[0]);

        assert!(WinOcr::with_language("").is_err());
        assert!(WinOcr::with_language("zz-ZZ").is_err());
        assert!(ocr.recognize_bytes(0, 10, &[]).is_err());
        assert!(ocr.recognize_bytes(10, 0, &[]).is_err());
        assert!(ocr.recognize_bytes(10, 10, &[0u8; 4]).is_err());
        assert!(ocr.recognize_bytes(u32::MAX, 4, &[]).is_err());
        assert!(ocr.recognize_bytes(ocr.max_dimension() + 1, 4, &[]).is_err());
    }

    #[test]
    fn blank_bgra_frame_yields_empty_ocr_without_error() {
        let ocr = WinOcr::new().expect("WinOcr::new");
        let blank = Bgra::black(128, 64);
        let out = ocr.recognize_bgra(&blank).expect("recognize blank frame");
        assert!(out.text.trim().is_empty(), "unexpected OCR text on blank image: {:?}", out.text);
        assert!(out.items.is_empty());
    }

    #[test]
    fn recognizes_controlled_bgra_text_with_pixel_bounds() {
        let ocr = WinOcr::with_language("en-US")
            .or_else(|_| WinOcr::new())
            .expect("English or default WinOcr");
        let frame = render_text_bgra(480, 160, "Freefall OCR 42", 48, 44);
        let out = ocr.recognize_bgra(&frame).expect("recognize rendered BGRA text");
        let normalized = out.text.to_ascii_lowercase();
        assert!(
            normalized.contains("freefall") && normalized.contains("ocr") && normalized.contains("42"),
            "expected rendered text in OCR output, got {:?}",
            out.text
        );
        let lines: Vec<&OcrItem> = out.items.iter().filter(|i| i.kind == OcrKind::Line).collect();
        let words: Vec<&OcrItem> = out.items.iter().filter(|i| i.kind == OcrKind::Word).collect();
        assert!(!lines.is_empty(), "expected line items");
        assert!(words.len() >= 3, "expected word items, got {words:?}");
        for item in &out.items {
            assert_eq!(item.source, OCR_SOURCE);
            assert_eq!(item.confidence, None);
            assert!(item.rect[0] >= 0 && item.rect[1] >= 0 && item.rect[2] > 0 && item.rect[3] > 0);
            assert!(item.rect[0] + item.rect[2] <= 480 && item.rect[1] + item.rect[3] <= 160);
        }
        let ocr_word = words
            .iter()
            .find(|w| w.text.eq_ignore_ascii_case("ocr"))
            .expect("word 'OCR' with bounding box");
        assert!(
            ocr_word.rect[0] >= 35 && ocr_word.rect[1] >= 25 && ocr_word.rect[1] <= 90,
            "unexpected bounding box for OCR word: {:?}",
            ocr_word.rect
        );
    }

    #[test]
    fn reuses_engine_and_handles_thread_winrt_init_cleanly() {
        let ocr = WinOcr::new().expect("WinOcr::new");
        let frame_a = render_text_bgra(320, 120, "Alpha 1", 32, 32);
        let frame_b = render_text_bgra(320, 120, "Beta 2", 32, 32);
        assert!(ocr.recognize_bgra(&frame_a).unwrap().text.to_ascii_lowercase().contains("alpha"));
        assert!(ocr.recognize_bgra(&frame_b).unwrap().text.to_ascii_lowercase().contains("beta"));

        let handle = std::thread::spawn(|| {
            let worker_ocr = WinOcr::new().expect("worker WinOcr::new");
            let frame = render_text_bgra(320, 120, "Worker 9", 32, 32);
            let out = worker_ocr.recognize_bgra(&frame).expect("worker recognize");
            assert!(out.text.to_ascii_lowercase().contains("worker"));
        });
        handle.join().expect("worker thread completed without WinRT teardown panic");
    }

    #[test]
    fn scoped_ocr_masks_password_rects_without_modifying_original_frame() {
        let ocr = WinOcr::with_language("en-US")
            .or_else(|_| WinOcr::new())
            .expect("English or default WinOcr");
        let scoped = ScopedOcr::with_ocr(ocr);
        let original = render_lines_bgra(500, 200, &[("Visible Label 42", 40, 24), ("SecretPass99", 40, 110)]);
        let before = original.clone();
        let target = TargetBinding {
            pid: 123,
            start_time: 456,
        };
        // Cover the entire password text row, extending slightly left of x=0 to verify clipping.
        let pw_rects = [[-12, 100, 420, 60]];
        let res = scoped
            .recognize_private_frame(&original, Some(target), target, [0.0, 0.0, 500.0, 200.0], Ok(&pw_rects))
            .expect("scoped private OCR");

        // 1. Original frame buffer must remain byte-for-byte untouched.
        assert_eq!(original, before, "original captured BGRA must never be mutated");
        assert_eq!(res.masked_regions, 1);
        assert_eq!(res.owner, target);
        assert_eq!(res.frame, [500, 200]);

        // 2. Visible text must be recognized with normalized coordinates and no invented confidence.
        let joined: String = res
            .items
            .iter()
            .filter(|i| i.kind == OcrKind::Word)
            .map(|i| i.text.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            joined.contains("visible") && joined.contains("42"),
            "expected unmasked visible text, got {joined:?}"
        );
        // 3. Password region text must never appear in sanitized OCR output.
        assert!(
            !joined.contains("secret") && !joined.contains("pass") && !joined.contains("99"),
            "masked password text leaked into OCR output: {joined:?}"
        );
        for item in &res.items {
            assert_eq!(item.source, OCR_SOURCE);
            assert_eq!(item.confidence, None);
            assert_eq!(item.owner, target);
            assert_eq!(
                item.center_px,
                [
                    item.rect_px[0] + item.rect_px[2] / 2,
                    item.rect_px[1] + item.rect_px[3] / 2
                ]
            );
            assert!(item.rect_norm1000.iter().all(|&v| (0..=1000).contains(&v)));
        }
    }

    #[test]
    fn scoped_ocr_fails_closed_on_missing_owner_mismatch_or_uia_error() {
        let ocr = WinOcr::new().expect("WinOcr::new");
        let scoped = ScopedOcr::with_ocr(ocr);
        let img = render_text_bgra(320, 120, "Sensitive 1", 32, 32);
        let target = TargetBinding { pid: 10, start_time: 20 };
        let other = TargetBinding { pid: 11, start_time: 20 };

        // FullScreen / missing owner refuses OCR.
        assert!(
            scoped
                .recognize_private_frame(&img, None, target, [0.0, 0.0, 320.0, 120.0], Ok(&[]))
                .is_err()
        );
        // Target mismatch refuses OCR.
        assert!(
            scoped
                .recognize_private_frame(&img, Some(other), target, [0.0, 0.0, 320.0, 120.0], Ok(&[]))
                .is_err()
        );
        // UIA password discovery failure must fail closed and never treat Err as "no passwords".
        let err = scoped
            .recognize_private_frame(
                &img,
                Some(target),
                target,
                [0.0, 0.0, 320.0, 120.0],
                Err("uia: incomplete element tree"),
            )
            .unwrap_err();
        assert!(!err.contains("Sensitive"), "error must never leak OCR text: {err}");

        // Full capture + AX integration fails closed for an exited target without network/WS.
        let mut cap = WinCapture::new(Some(target)).expect("WinCapture::new");
        let ax = WinAx::new().expect("WinAx::new");
        let plan = CapturePlan {
            region: [0.0, 0.0, 320.0, 120.0],
            keep: Some(vec![[0.0, 0.0, 320.0, 120.0]]),
            windows: Some(1),
        };
        assert!(scoped.capture_and_recognize(&mut cap, &ax, target, 1, &plan).is_err());
    }

    #[test]
    fn unified_windows_screen_state_preserves_uia_and_blocks_ocr_actions() {
        let ocr = WinOcr::with_language("en-US")
            .or_else(|_| WinOcr::new())
            .expect("English or default WinOcr");
        let scoped = ScopedOcr::with_ocr(ocr);
        let target = TargetBinding { pid: 99, start_time: 77 };
        let img = render_lines_bgra(480, 180, &[("OK Button", 30, 20), ("SecretPin123", 30, 100)]);
        let res = scoped
            .recognize_private_frame(&img, Some(target), target, [0.0, 0.0, 480.0, 180.0], Ok(&[[20, 95, 360, 55]]))
            .expect("scoped OCR");

        let root = freefall_client_core::privacy::AxNode {
            role: "button".into(),
            title: Some("OK".into()),
            enabled: true,
            owner: Some(target),
            rect: [25, 18, 110, 40],
            ..Default::default()
        };
        let state = ScreenState::private(
            Some(5),
            1,
            target,
            [0.0, 0.0, 480.0, 180.0],
            [480, 180],
            &[root],
            res.to_core_observations(),
        )
        .expect("unified ScreenState");

        assert_eq!(state.uia_elements.len(), 1);
        assert_eq!(state.action_element(1).unwrap().title.as_deref(), Some("OK"));
        assert!(state.action_element(2).is_none());
        assert!(!state.ocr_observations.is_empty());
        assert!(
            state
                .ocr_observations
                .iter()
                .all(|o| o.source == "ocr" && o.confidence.is_none() && o.owner == target)
        );
        let text_all: String = state
            .ocr_observations
            .iter()
            .map(|o| o.text.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(text_all.contains("ok") || text_all.contains("button"));
        assert!(!text_all.contains("secret") && !text_all.contains("123"));

        // Real capture_screen_state fails closed on FullScreen plan / exited target.
        let mut cap = WinCapture::new(None).expect("WinCapture");
        let mut ax = WinAx::new().expect("WinAx");
        let fs_plan = CapturePlan {
            region: [0.0, 0.0, 480.0, 180.0],
            keep: None,
            windows: None,
        };
        assert!(scoped.capture_screen_state(&mut cap, &mut ax, target, 1, &fs_plan).is_err());
    }

    #[test]
    fn local_transport_orchestration_with_masked_win_ocr_propagates_safely() {
        use std::cell::RefCell;

        use freefall_client_core::ai_provider::{
            AiInterpretRequest, AiProviderBackend, AiProviderConfig, AiProviderError, AiProviderKind, ApiKey,
        };
        use freefall_client_core::fakes;
        use freefall_client_core::privacy::{AxNode, CaptureScope};
        use freefall_client_core::tool_orchestrator::{OrchestrationOptions, OrchestrationStatus};
        use freefall_client_core::transport::LocalTransport;
        use freefall_client_core::{Client, ClientConfig};

        struct InspectAi(RefCell<String>);
        impl AiProviderBackend for InspectAi {
            fn call(&self, _cfg: &AiProviderConfig, req: &AiInterpretRequest) -> Result<String, AiProviderError> {
                *self.0.borrow_mut() = req.sanitized_screen_summary.clone().unwrap_or_default();
                Ok(r#"{"status":"completed","summary":"Inspected masked OCR cleanly"}"#.into())
            }
        }

        let ocr = WinOcr::with_language("en-US")
            .or_else(|_| WinOcr::new())
            .expect("English or default WinOcr");
        let scoped = ScopedOcr::with_ocr(ocr);
        let target = TargetBinding { pid: 99, start_time: 77 };
        let img = render_lines_bgra(480, 180, &[("Continue Action", 30, 20), ("TopSecret999", 30, 100)]);

        let (backends, h) = fakes::backends(Some(target));
        *h.tree.borrow_mut() = vec![AxNode {
            role: "button".into(),
            title: Some("Proceed".into()),
            enabled: true,
            owner: Some(target),
            rect: [20, 20, 100, 30],
            ..Default::default()
        }];
        let mut cfg = ClientConfig::new(crate::CLIENT_NAME);
        cfg.mode = freefall_client_core::protocol::Mode::Background;
        cfg.scope = CaptureScope::Private {
            display: 1,
            binding: target,
            name: "LocalApp".into(),
        };
        let mut client = Client::new(cfg, LocalTransport::new(), backends);
        let mut ai_cfg = AiProviderConfig::new(AiProviderKind::OpenAi);
        ai_cfg.api_key = Some(ApiKey::new("sk-winocr-72b2").unwrap());
        let ai = InspectAi(RefCell::new(String::new()));

        let res = client.run_tool_orchestration_with_ocr(
            "Check Continue banner",
            &ai_cfg,
            &ai,
            &OrchestrationOptions::default(),
            &mut |c| {
                let seq = c.screen_state().and_then(|s| s.frame_seq).ok_or("no frame_seq")?;
                let ocr_res = scoped.recognize_private_frame(
                    &img,
                    Some(target),
                    target,
                    [0.0, 0.0, 480.0, 180.0],
                    Ok(&[[20, 95, 360, 55]]),
                )?;
                c.attach_local_ocr(seq, ocr_res.to_core_observations())
            },
            || false,
        );
        assert_eq!(res.status, OrchestrationStatus::Completed, "{res:?}");
        let sent_ctx = ai.0.borrow().to_ascii_lowercase();
        assert!(sent_ctx.contains("continue") || sent_ctx.contains("action"), "{sent_ctx}");
        assert!(!sent_ctx.contains("topsecret") && !sent_ctx.contains("999"), "{sent_ctx}");
    }

    #[test]
    fn attach_private_ocr_shared_enforces_single_use_bgra_and_privacy_guards() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use freefall_client_core::backend::{Accessibility, AxAction, Capture, Frame};
        use freefall_client_core::fakes;
        use freefall_client_core::privacy::{AxNode, CapturePlan, CaptureScope, WindowInfo};
        use freefall_client_core::protocol::{AxElement, DisplayInfo};
        use freefall_client_core::transport::LocalTransport;
        use freefall_client_core::{Client, ClientConfig};

        struct SharedCapture {
            target: TargetBinding,
            img_bytes: Vec<u8>,
            pending: Option<(Vec<u8>, u32, u32, Option<TargetBinding>)>,
            grab_calls: Arc<AtomicUsize>,
            grab_local_calls: Arc<AtomicUsize>,
            fail_owner: Arc<AtomicBool>,
        }
        impl Capture for SharedCapture {
            fn displays(&self) -> Vec<DisplayInfo> {
                vec![DisplayInfo {
                    id: 1,
                    width_pt: 480.0,
                    height_pt: 180.0,
                    scale: 1.0,
                    origin: [0.0, 0.0],
                }]
            }
            fn display_bounds(&self, display: u32) -> Option<[f64; 4]> {
                (display == 1).then_some([0.0, 0.0, 480.0, 180.0])
            }
            fn windows(&self) -> Vec<WindowInfo> {
                vec![WindowInfo {
                    owner: self.target,
                    rect: [0.0, 0.0, 480.0, 180.0],
                    on_screen: true,
                }]
            }
            fn grab(&mut self, _display: u32, _plan: &CapturePlan) -> Result<Frame, String> {
                self.grab_calls.fetch_add(1, Ordering::SeqCst);
                Err("unexpected JPEG grab on LocalTransport".into())
            }
            fn grab_local(&mut self, _display: u32, _plan: &CapturePlan) -> Result<Frame, String> {
                self.grab_local_calls.fetch_add(1, Ordering::SeqCst);
                let owner = if self.fail_owner.load(Ordering::SeqCst) {
                    Some(TargetBinding {
                        pid: self.target.pid + 1,
                        start_time: self.target.start_time,
                    })
                } else {
                    Some(self.target)
                };
                self.pending = Some((self.img_bytes.clone(), 480, 180, owner));
                Ok(Frame {
                    jpeg: Vec::new(),
                    width: 480,
                    height: 180,
                    owner: Some(self.target),
                })
            }
            fn take_last_bgra(&mut self) -> Option<(Vec<u8>, u32, u32, Option<TargetBinding>)> {
                self.pending.take()
            }
        }
        struct StrictAx {
            target: TargetBinding,
            pw_error: Arc<AtomicBool>,
        }
        impl Accessibility for StrictAx {
            fn tree(&mut self, _t: TargetBinding, _r: [f64; 4], _f: [u32; 2]) -> Result<Vec<AxNode>, String> {
                Ok(vec![AxNode {
                    role: "button".into(),
                    title: Some("Proceed".into()),
                    enabled: true,
                    owner: Some(self.target),
                    rect: [20, 20, 100, 30],
                    ..Default::default()
                }])
            }
            fn act(&mut self, _t: TargetBinding, _e: &AxElement, _a: &AxAction) -> Result<&'static str, String> {
                Ok("ax-press")
            }
            fn password_rects_strict(
                &self,
                _target: TargetBinding,
                _region: [f64; 4],
                _frame: [u32; 2],
            ) -> Result<Vec<[i64; 4]>, String> {
                if self.pw_error.load(Ordering::SeqCst) {
                    Err("uia incomplete".into())
                } else {
                    Ok(vec![[20, 95, 360, 55]])
                }
            }
        }
        let ocr = WinOcr::with_language("en-US")
            .or_else(|_| WinOcr::new())
            .expect("English or default WinOcr");
        let scoped = ScopedOcr::with_ocr(ocr);
        let target = TargetBinding { pid: 101, start_time: 55 };
        let img = render_lines_bgra(480, 180, &[("Continue Action", 30, 20), ("TopSecret999", 30, 100)]);
        let grab_calls = Arc::new(AtomicUsize::new(0));
        let grab_local_calls = Arc::new(AtomicUsize::new(0));
        let pw_error = Arc::new(AtomicBool::new(false));
        let fail_owner = Arc::new(AtomicBool::new(false));
        let (mut backends, _h) = fakes::backends(Some(target));
        backends.capture = Box::new(SharedCapture {
            target,
            img_bytes: img.data.clone(),
            pending: None,
            grab_calls: grab_calls.clone(),
            grab_local_calls: grab_local_calls.clone(),
            fail_owner: fail_owner.clone(),
        });
        backends.ax = Box::new(StrictAx {
            target,
            pw_error: pw_error.clone(),
        });
        let mut cfg = ClientConfig::new(crate::CLIENT_NAME);
        cfg.mode = freefall_client_core::protocol::Mode::Background;
        cfg.scope = CaptureScope::Private {
            display: 1,
            binding: target,
            name: "LocalApp".into(),
        };
        let mut client = Client::new(cfg, LocalTransport::new(), backends);
        assert!(client.capture_once().expect("capture_once"));
        assert_eq!(grab_calls.load(Ordering::SeqCst), 0);
        assert_eq!(grab_local_calls.load(Ordering::SeqCst), 1);

        let count = scoped.attach_private_ocr_shared(&mut client).expect("shared OCR");
        assert!(count > 0);
        let state = client.screen_state().expect("screen state");
        let obs_text = state
            .ocr_observations
            .iter()
            .map(|o| o.text.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(obs_text.contains("continue") || obs_text.contains("action"), "{obs_text}");
        assert!(!obs_text.contains("topsecret") && !obs_text.contains("999"), "{obs_text}");

        // Second attach on the same snapshot must fail closed because BGRA is single-use.
        let second = scoped.attach_private_ocr_shared(&mut client);
        assert!(second.is_err(), "single-use BGRA must be drained");

        // Incomplete strict password discovery must fail closed on a fresh capture.
        pw_error.store(true, Ordering::SeqCst);
        assert!(client.capture_once().expect("capture_once 2"));
        assert!(scoped.attach_private_ocr_shared(&mut client).is_err());

        // Mismatched frame owner must fail closed even when UIA is complete.
        pw_error.store(false, Ordering::SeqCst);
        fail_owner.store(true, Ordering::SeqCst);
        assert!(client.capture_once().expect("capture_once 3"));
        assert!(scoped.attach_private_ocr_shared(&mut client).is_err());
    }
}
