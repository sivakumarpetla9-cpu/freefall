//! Windows 11 push-to-talk microphone capture via `winmm.dll` (WaveIn API).
//!
//! Uses only standard Windows system `winmm.dll` (`waveIn*`) without extra
//! Cargo crates or external native DLLs. Continuous recording and disk audio
//! persistence are disabled: audio buffers live strictly in bounded memory
//! between explicit `start_recording` and `stop_recording` / `cancel_recording`,
//! and are zeroed upon drop or cancellation.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use freefall_client_core::voice::{AudioCaptureConfig, MicCaptureBackend, RecordedAudio, VoiceError};

const WAVE_MAPPER: u32 = u32::MAX;
const WAVE_FORMAT_PCM: u16 = 1;
const WHDR_DONE: u32 = 0x0000_0001;
const CALLBACK_NULL: u32 = 0;

const MMSYSERR_NOERROR: u32 = 0;
const MMSYSERR_BADDEVICEID: u32 = 2;
const MMSYSERR_NOTENABLED: u32 = 3;
const MMSYSERR_ALLOCATED: u32 = 4;
const MMSYSERR_NODRIVER: u32 = 6;
const MMSYSERR_NOMEM: u32 = 7;
const MMSYSERR_NOTSUPPORTED: u32 = 8;
const WAVERR_BADFORMAT: u32 = 32;

const MAXPNAMELEN: usize = 32;
const BUFFER_SLOTS: usize = 4;
const CHUNK_MS: usize = 100;

#[allow(clippy::upper_case_acronyms)]
type HWAVEIN = *mut c_void;

#[allow(clippy::upper_case_acronyms)]
#[repr(C)]
#[derive(Clone, Copy)]
struct WAVEFORMATEX {
    w_format_tag: u16,
    n_channels: u16,
    n_samples_per_sec: u32,
    n_avg_bytes_per_sec: u32,
    n_block_align: u16,
    w_bits_per_sample: u16,
    cb_size: u16,
}

#[allow(clippy::upper_case_acronyms)]
#[repr(C)]
struct WAVEINCAPSW {
    w_mid: u16,
    w_pid: u16,
    v_driver_version: u32,
    sz_pname: [u16; MAXPNAMELEN],
    dw_formats: u32,
    w_channels: u16,
    w_reserved1: u16,
}

#[allow(clippy::upper_case_acronyms)]
#[repr(C)]
struct WAVEHDR {
    lp_data: *mut i8,
    dw_buffer_length: u32,
    dw_bytes_recorded: u32,
    dw_user: usize,
    dw_flags: u32,
    dw_loops: u32,
    lp_next: *mut WAVEHDR,
    reserved: usize,
}

#[link(name = "winmm")]
unsafe extern "system" {
    fn waveInGetNumDevs() -> u32;
    fn waveInGetDevCapsW(u_device_id: usize, pwic: *mut WAVEINCAPSW, cbwic: u32) -> u32;
    fn waveInOpen(
        phwi: *mut HWAVEIN,
        u_device_id: u32,
        pwfx: *const WAVEFORMATEX,
        dw_callback: usize,
        dw_instance: usize,
        fdw_open: u32,
    ) -> u32;
    fn waveInPrepareHeader(hwi: HWAVEIN, pwh: *mut WAVEHDR, cbwh: u32) -> u32;
    fn waveInUnprepareHeader(hwi: HWAVEIN, pwh: *mut WAVEHDR, cbwh: u32) -> u32;
    fn waveInAddBuffer(hwi: HWAVEIN, pwh: *mut WAVEHDR, cbwh: u32) -> u32;
    fn waveInStart(hwi: HWAVEIN) -> u32;
    fn waveInStop(hwi: HWAVEIN) -> u32;
    fn waveInReset(hwi: HWAVEIN) -> u32;
    fn waveInClose(hwi: HWAVEIN) -> u32;
}

/// Map a Windows `MMSYSERR_*` / `WAVERR_*` return code into a structured [`VoiceError`].
pub fn map_mmresult_to_voice_error(code: u32, context: &str) -> VoiceError {
    match code {
        MMSYSERR_BADDEVICEID | MMSYSERR_NODRIVER => VoiceError::MicUnavailable(format!("{context} (code {code})")),
        MMSYSERR_ALLOCATED => VoiceError::MicUnavailable(format!("{context}: microphone in use (code {code})")),
        MMSYSERR_NOTENABLED => VoiceError::PermissionDenied(format!("{context}: input disabled or denied (code {code})")),
        WAVERR_BADFORMAT | MMSYSERR_NOTSUPPORTED => {
            VoiceError::UnsupportedAudioFormat(format!("{context} (code {code})"))
        }
        MMSYSERR_NOMEM => VoiceError::MicUnavailable(format!("{context}: out of multimedia memory (code {code})")),
        other => VoiceError::PermissionDenied(format!("{context} failed with mmresult={other}")),
    }
}

/// Enumerate active Windows WaveIn capture device names without starting capture.
pub fn list_input_devices() -> Vec<String> {
    // SAFETY: `waveInGetNumDevs` and `waveInGetDevCapsW` query Windows audio endpoints without allocating drivers.
    unsafe {
        let count = waveInGetNumDevs();
        let mut names = Vec::with_capacity(count as usize);
        for idx in 0..count {
            let mut caps: WAVEINCAPSW = zeroed();
            if waveInGetDevCapsW(idx as usize, &mut caps, size_of::<WAVEINCAPSW>() as u32) == MMSYSERR_NOERROR {
                let end = caps.sz_pname.iter().position(|&c| c == 0).unwrap_or(MAXPNAMELEN);
                let name = String::from_utf16_lossy(&caps.sz_pname[..end]).trim().to_string();
                if !name.is_empty() {
                    names.push(name);
                }
            }
        }
        names
    }
}

#[allow(clippy::vec_box)]
struct ActiveWaveCapture {
    handle: HWAVEIN,
    cfg: AudioCaptureConfig,
    started_at: Instant,
    headers: Vec<Box<WAVEHDR>>,
    buffers: Vec<Vec<u8>>,
    captured: Vec<u8>,
}

impl ActiveWaveCapture {
    fn drain_done_buffers(&mut self, requeue: bool) {
        let mut full = self.captured.len() >= self.cfg.max_bytes
            || self.started_at.elapsed() >= self.cfg.max_duration;
        for (hdr, buf) in self.headers.iter_mut().zip(self.buffers.iter_mut()) {
            if (hdr.dw_flags & WHDR_DONE) == 0 {
                continue;
            }
            let recorded = (hdr.dw_bytes_recorded as usize).min(buf.len());
            if recorded > 0 && !full {
                let remaining = self.cfg.max_bytes.saturating_sub(self.captured.len());
                let take = recorded.min(remaining);
                self.captured.extend_from_slice(&buf[..take]);
                full = self.captured.len() >= self.cfg.max_bytes
                    || self.started_at.elapsed() >= self.cfg.max_duration;
            }
            buf.fill(0);
            if requeue && !full {
                hdr.dw_bytes_recorded = 0;
                // SAFETY: `self.handle` is open and `hdr`/`buf` remain pinned in `Box`/`Vec` for this call.
                unsafe {
                    let _ = waveInAddBuffer(self.handle, hdr.as_mut(), size_of::<WAVEHDR>() as u32);
                }
            }
        }
    }

    fn shutdown(&mut self, keep_audio: bool) -> Vec<u8> {
        // SAFETY: stops, resets, unprepares headers, and closes `self.handle` cleanly once.
        unsafe {
            if !self.handle.is_null() {
                let _ = waveInStop(self.handle);
                let _ = waveInReset(self.handle);
            }
        }
        self.drain_done_buffers(false);
        // SAFETY: `waveInReset` marks buffers done so `waveInUnprepareHeader` succeeds cleanly.
        unsafe {
            if !self.handle.is_null() {
                for hdr in &mut self.headers {
                    let _ = waveInUnprepareHeader(self.handle, hdr.as_mut(), size_of::<WAVEHDR>() as u32);
                }
                let _ = waveInClose(self.handle);
                self.handle = null_mut();
            }
        }
        for buf in &mut self.buffers {
            buf.fill(0);
        }
        self.headers.clear();
        self.buffers.clear();
        if keep_audio {
            std::mem::take(&mut self.captured)
        } else {
            self.captured.fill(0);
            self.captured.clear();
            Vec::new()
        }
    }
}

impl Drop for ActiveWaveCapture {
    fn drop(&mut self) {
        let _ = self.shutdown(false);
    }
}

// SAFETY: `ActiveWaveCapture` owns an exclusive WinMM `HWAVEIN` handle and pinned buffers;
// all accesses are serialized under `Mutex<ActiveWaveCapture>`, and the background poller thread
// is joined before `shutdown` closes `HWAVEIN`.
unsafe impl Send for ActiveWaveCapture {}

struct RunningWaveCapture {
    inner: Arc<Mutex<ActiveWaveCapture>>,
    stop_poll: Arc<AtomicBool>,
    poller: Option<JoinHandle<()>>,
}

impl RunningWaveCapture {
    fn start_poller(cap: ActiveWaveCapture) -> Self {
        let inner = Arc::new(Mutex::new(cap));
        let stop_poll = Arc::new(AtomicBool::new(false));
        let inner_bg = Arc::clone(&inner);
        let stop_bg = Arc::clone(&stop_poll);
        let poller = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                {
                    let Ok(mut guard) = inner_bg.lock() else {
                        break;
                    };
                    guard.drain_done_buffers(true);
                    let reached_limit = guard.captured.len() >= guard.cfg.max_bytes
                        || guard.started_at.elapsed() >= guard.cfg.max_duration;
                    if reached_limit {
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(40));
            }
        });
        RunningWaveCapture {
            inner,
            stop_poll,
            poller: Some(poller),
        }
    }

    fn shutdown(&mut self, keep_audio: bool) -> (Vec<u8>, Duration, u32, u16, u16, usize, Duration) {
        self.stop_poll.store(true, Ordering::SeqCst);
        if let Some(handle) = self.poller.take() {
            let _ = handle.join();
        }
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let duration = guard.started_at.elapsed().min(guard.cfg.max_duration);
        let rate = guard.cfg.sample_rate_hz;
        let channels = guard.cfg.channels;
        let bits = guard.cfg.bits_per_sample;
        let max_bytes = guard.cfg.max_bytes;
        let max_duration = guard.cfg.max_duration;
        let pcm16_le = guard.shutdown(keep_audio);
        (pcm16_le, duration, rate, channels, bits, max_bytes, max_duration)
    }
}

impl Drop for RunningWaveCapture {
    fn drop(&mut self) {
        self.stop_poll.store(true, Ordering::SeqCst);
        if let Some(handle) = self.poller.take() {
            let _ = handle.join();
        }
    }
}

/// Native Windows 11 push-to-talk microphone capture backend using `winmm.dll`.
#[derive(Default)]
pub struct WinPushToTalkMic {
    active: Option<RunningWaveCapture>,
}

impl WinPushToTalkMic {
    pub fn new() -> Self {
        Self::default()
    }

    /// Collect any completed DMA chunks during an ongoing push-to-talk press.
    pub fn poll(&mut self) {
        if let Some(running) = self.active.as_ref()
            && let Ok(mut cap) = running.inner.lock()
        {
            cap.drain_done_buffers(true);
        }
    }
}

impl MicCaptureBackend for WinPushToTalkMic {
    fn is_available(&self) -> Result<Vec<String>, VoiceError> {
        let devs = list_input_devices();
        if devs.is_empty() {
            return Err(VoiceError::MicUnavailable("no Windows audio input devices detected".into()));
        }
        Ok(devs)
    }

    fn start_recording(&mut self, cfg: &AudioCaptureConfig) -> Result<(), VoiceError> {
        cfg.validate()?;
        if self.active.is_some() {
            return Err(VoiceError::InvalidAudioConfig("Windows mic recording already started".into()));
        }
        let devs = self.is_available()?;
        let _ = devs;

        let fmt = WAVEFORMATEX {
            w_format_tag: WAVE_FORMAT_PCM,
            n_channels: cfg.channels,
            n_samples_per_sec: cfg.sample_rate_hz,
            n_avg_bytes_per_sec: cfg.sample_rate_hz * u32::from(cfg.channels) * u32::from(cfg.bits_per_sample / 8),
            n_block_align: cfg.channels * (cfg.bits_per_sample / 8),
            w_bits_per_sample: cfg.bits_per_sample,
            cb_size: 0,
        };

        let mut handle: HWAVEIN = null_mut();
        // SAFETY: `fmt` lives on stack for `waveInOpen`; `CALLBACK_NULL` disables async callbacks.
        let rc = unsafe { waveInOpen(&mut handle, WAVE_MAPPER, &fmt, 0, 0, CALLBACK_NULL) };
        if rc != MMSYSERR_NOERROR || handle.is_null() {
            return Err(map_mmresult_to_voice_error(rc, "waveInOpen"));
        }

        let chunk_bytes = ((cfg.sample_rate_hz as usize * 2 * CHUNK_MS) / 1000).clamp(640, cfg.max_bytes);
        let mut buffers = Vec::with_capacity(BUFFER_SLOTS);
        let mut headers = Vec::with_capacity(BUFFER_SLOTS);
        for _ in 0..BUFFER_SLOTS {
            let mut buf = vec![0u8; chunk_bytes];
            let mut hdr = Box::new(WAVEHDR {
                lp_data: buf.as_mut_ptr().cast(),
                dw_buffer_length: buf.len() as u32,
                dw_bytes_recorded: 0,
                dw_user: 0,
                dw_flags: 0,
                dw_loops: 0,
                lp_next: null_mut(),
                reserved: 0,
            });
            // SAFETY: `buf` heap allocation stays pinned inside `buffers` until `ActiveWaveCapture::shutdown`.
            let prc = unsafe { waveInPrepareHeader(handle, hdr.as_mut(), size_of::<WAVEHDR>() as u32) };
            if prc != MMSYSERR_NOERROR {
                let mut tmp = ActiveWaveCapture {
                    handle,
                    cfg: cfg.clone(),
                    started_at: Instant::now(),
                    headers,
                    buffers,
                    captured: Vec::new(),
                };
                tmp.shutdown(false);
                return Err(map_mmresult_to_voice_error(prc, "waveInPrepareHeader"));
            }
            let arc = unsafe { waveInAddBuffer(handle, hdr.as_mut(), size_of::<WAVEHDR>() as u32) };
            if arc != MMSYSERR_NOERROR {
                headers.push(hdr);
                buffers.push(buf);
                let mut tmp = ActiveWaveCapture {
                    handle,
                    cfg: cfg.clone(),
                    started_at: Instant::now(),
                    headers,
                    buffers,
                    captured: Vec::new(),
                };
                tmp.shutdown(false);
                return Err(map_mmresult_to_voice_error(arc, "waveInAddBuffer"));
            }
            buffers.push(buf);
            headers.push(hdr);
        }

        // SAFETY: all buffers are prepared and queued on open `handle`.
        let src = unsafe { waveInStart(handle) };
        if src != MMSYSERR_NOERROR {
            let mut tmp = ActiveWaveCapture {
                handle,
                cfg: cfg.clone(),
                started_at: Instant::now(),
                headers,
                buffers,
                captured: Vec::new(),
            };
            tmp.shutdown(false);
            return Err(map_mmresult_to_voice_error(src, "waveInStart"));
        }

        self.active = Some(RunningWaveCapture::start_poller(ActiveWaveCapture {
            handle,
            cfg: cfg.clone(),
            started_at: Instant::now(),
            headers,
            buffers,
            captured: Vec::new(),
        }));
        Ok(())
    }

    fn stop_recording(&mut self) -> Result<RecordedAudio, VoiceError> {
        let mut running = self
            .active
            .take()
            .ok_or_else(|| VoiceError::InvalidAudioConfig("no active Windows recording to stop".into()))?;
        let (pcm16_le, duration, rate, channels, bits, max_bytes, max_duration) = running.shutdown(true);
        if pcm16_le.is_empty() {
            return Err(VoiceError::EmptyAudio);
        }
        let audio = RecordedAudio {
            pcm16_le,
            sample_rate_hz: rate,
            channels,
            bits_per_sample: bits,
            duration: duration.max(Duration::from_millis(1)),
        };
        audio.validate(max_bytes, max_duration)?;
        Ok(audio)
    }

    fn cancel_recording(&mut self) {
        if let Some(mut running) = self.active.take() {
            let _ = running.shutdown(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_windows_mm_errors_and_enforces_consent_before_opening_device() {
        assert!(matches!(
            map_mmresult_to_voice_error(MMSYSERR_NODRIVER, "waveInOpen"),
            VoiceError::MicUnavailable(_)
        ));
        assert!(matches!(
            map_mmresult_to_voice_error(MMSYSERR_ALLOCATED, "waveInOpen"),
            VoiceError::MicUnavailable(_)
        ));
        assert!(matches!(
            map_mmresult_to_voice_error(MMSYSERR_NOTENABLED, "waveInOpen"),
            VoiceError::PermissionDenied(_)
        ));
        assert!(matches!(
            map_mmresult_to_voice_error(WAVERR_BADFORMAT, "waveInOpen"),
            VoiceError::UnsupportedAudioFormat(_)
        ));

        let mut mic = WinPushToTalkMic::new();
        let unconsented = AudioCaptureConfig::default();
        assert!(matches!(
            mic.start_recording(&unconsented),
            Err(VoiceError::PermissionDenied(_))
        ));

        // Enumerating devices stays read-only and never panics regardless of host hardware count.
        let _devices = list_input_devices();
        mic.cancel_recording();
    }
}
