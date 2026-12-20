//! Windows-native Speech Synthesis (SAPI5 `ISpVoice` COM) backend.
//!
//! Uses Windows COM (`sapi.dll` shipped with Windows 11) via `CoCreateInstance`
//! cleanly on the initialized MTA apartment without external crates, PowerShell,
//! or model downloads. Uses `SPF_IS_NOT_XML` + async chunked wait so playback
//! cannot parse XML/SSML tags and stops immediately on cancellation.

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::time::Instant;

use freefall_client_core::tts::{TtsBackend, TtsConfig, TtsError, TtsProviderKind, TtsRequest, TtsResult, TtsVoiceInfo, validate_tts_call};
use windows::Win32::System::Com::{CLSCTX_ALL, CoCreateInstance, CoTaskMemFree};
use windows::core::{GUID, HRESULT, IUnknown, Interface};

const CLSID_SP_VOICE: GUID = GUID::from_u128(0x96749377_3391_11D2_9EE3_00C04F797396);
const IID_ISP_VOICE: GUID = GUID::from_u128(0x6C44DF74_72B9_4992_A1EC_EF996E0422D4);
const CLSID_SP_OBJECT_TOKEN_CATEGORY: GUID = GUID::from_u128(0xA910187F_0C7A_45AC_92CC_59EDAFB77B53);
const IID_ISP_OBJECT_TOKEN_CATEGORY: GUID = GUID::from_u128(0x2D3D3845_39AF_4850_BBF9_40B49780011D);

const SPCAT_VOICES: &str = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Speech\\Voices";

const SPF_ASYNC: u32 = 1 << 0;
const SPF_PURGEBEFORESPEAK: u32 = 1 << 1;
const SPF_IS_NOT_XML: u32 = 1 << 4;

const E_ACCESSDENIED_CODE: i32 = 0x8007_0005_u32 as i32;
const REGDB_E_CLASSNOTREG_CODE: i32 = 0x8004_0154_u32 as i32;
const SPERR_NOT_FOUND_CODE: i32 = 0x8004_503A_u32 as i32;
const SPERR_DEVICE_BUSY_CODE: i32 = 0x8004_5006_u32 as i32;
const SPERR_NO_AUDIO_DRIVER_CODE: i32 = 0x8004_5045_u32 as i32;

/// Convert normalized `rate` (`0.5..=2.0`) to SAPI5 `RateAdjust` (`-10..=10`).
pub fn rate_to_sapi_adjust(rate: f32) -> i32 {
    let clamped = rate.clamp(0.5, 2.0);
    if clamped < 1.0 {
        ((clamped - 1.0) / 0.5 * 10.0).round() as i32
    } else {
        ((clamped - 1.0) * 10.0).round() as i32
    }
    .clamp(-10, 10)
}

/// Map a Windows COM/SAPI `HRESULT` into a structured [`TtsError`].
pub fn map_sapi_hr_to_tts_error(hr: HRESULT, context: &str) -> TtsError {
    match hr.0 {
        REGDB_E_CLASSNOTREG_CODE => TtsError::ProviderUnavailable(format!("{context}: SAPI not registered")),
        SPERR_NOT_FOUND_CODE => TtsError::VoiceUnavailable(format!("{context}: requested voice not found")),
        SPERR_DEVICE_BUSY_CODE | SPERR_NO_AUDIO_DRIVER_CODE | E_ACCESSDENIED_CODE => {
            TtsError::AudioDeviceUnavailable(format!("{context}: HRESULT 0x{:08X}", hr.0 as u32))
        }
        other => TtsError::PlaybackFailed(format!("{context}: HRESULT 0x{:08X}", other as u32)),
    }
}

struct ComPtr(*mut c_void);

impl ComPtr {
    unsafe fn vtable_slot(&self, index: usize) -> *const c_void {
        // SAFETY: COM object's first pointer word is its vtable pointer.
        unsafe {
            let vtbl = *(self.0 as *const *const *const c_void);
            *vtbl.add(index)
        }
    }
}

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: slot 2 of `IUnknown` is `Release`.
            unsafe {
                let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(self.vtable_slot(2));
                release(self.0);
            }
            self.0 = null_mut();
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn co_task_mem_wide_to_string(ptr: *mut u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: SAPI `CoTaskMemAlloc` wide strings are NUL-terminated; bound scan defensively.
    unsafe {
        while len < 1024 && *ptr.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
        CoTaskMemFree(Some(ptr.cast()));
        s
    }
}

unsafe fn create_com(clsid: &GUID, iid: &GUID, context: &str) -> Result<ComPtr, TtsError> {
    // SAFETY: Caller has initialized COM via `crate::win::init()`.
    let unk: IUnknown = unsafe { CoCreateInstance(clsid, None, CLSCTX_ALL) }
        .map_err(|e| map_sapi_hr_to_tts_error(e.code(), context))?;
    let mut raw: *mut c_void = null_mut();
    // SAFETY: `IUnknown::query` runs `QueryInterface(iid, &mut raw)` and AddRefs `raw`.
    let qhr = unsafe { unk.query(iid, &mut raw) };
    if let Err(err) = qhr.ok() {
        return Err(map_sapi_hr_to_tts_error(err.code(), context));
    }
    if raw.is_null() {
        return Err(TtsError::ProviderUnavailable(format!("{context}: returned null COM pointer")));
    }
    Ok(ComPtr(raw))
}

unsafe fn enum_voice_tokens() -> Result<Vec<(TtsVoiceInfo, ComPtr)>, TtsError> {
    let cat = unsafe { create_com(&CLSID_SP_OBJECT_TOKEN_CATEGORY, &IID_ISP_OBJECT_TOKEN_CATEGORY, "SpObjectTokenCategory")? };
    let cat_id = to_wide_null(SPCAT_VOICES);

    // ISpObjectTokenCategory::SetId (slot 15)
    let set_id_hr: i32 = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32 =
            std::mem::transmute(cat.vtable_slot(15));
        f(cat.0, cat_id.as_ptr(), 0)
    };
    if let Err(err) = HRESULT(set_id_hr).ok() {
        return Err(map_sapi_hr_to_tts_error(err.code(), "SetId(SPCAT_VOICES)"));
    }

    // ISpObjectTokenCategory::EnumTokens (slot 18)
    let mut enum_raw: *mut c_void = null_mut();
    let enum_hr: i32 = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const u16, *const u16, *mut *mut c_void) -> i32 =
            std::mem::transmute(cat.vtable_slot(18));
        f(cat.0, null(), null(), &mut enum_raw)
    };
    if let Err(err) = HRESULT(enum_hr).ok() {
        return Err(map_sapi_hr_to_tts_error(err.code(), "EnumTokens"));
    }
    if enum_raw.is_null() {
        return Ok(Vec::new());
    }
    let enum_ptr = ComPtr(enum_raw);

    // IEnumSpObjectTokens::GetCount (slot 8)
    let mut count = 0u32;
    let cnt_hr: i32 = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
            std::mem::transmute(enum_ptr.vtable_slot(8));
        f(enum_ptr.0, &mut count)
    };
    if let Err(err) = HRESULT(cnt_hr).ok() {
        return Err(map_sapi_hr_to_tts_error(err.code(), "IEnumSpObjectTokens::GetCount"));
    }

    let mut out = Vec::with_capacity(count.min(64) as usize);
    for idx in 0..count.min(64) {
        let mut tok_raw: *mut c_void = null_mut();
        // IEnumSpObjectTokens::Item (slot 7)
        let item_hr: i32 = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(enum_ptr.vtable_slot(7));
            f(enum_ptr.0, idx, &mut tok_raw)
        };
        if HRESULT(item_hr).is_err() || tok_raw.is_null() {
            continue;
        }
        let tok = ComPtr(tok_raw);

        // ISpObjectToken::GetId (slot 16)
        let mut id_ptr: *mut u16 = null_mut();
        let id_hr: i32 = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
                std::mem::transmute(tok.vtable_slot(16));
            f(tok.0, &mut id_ptr)
        };
        let id = if HRESULT(id_hr).is_ok() {
            unsafe { co_task_mem_wide_to_string(id_ptr) }
        } else {
            format!("voice-{idx}")
        };

        // ISpDataKey::GetStringValue (slot 6) with NULL name returns friendly voice description.
        let mut name_ptr: *mut u16 = null_mut();
        let name_hr: i32 = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const u16, *mut *mut u16) -> i32 =
                std::mem::transmute(tok.vtable_slot(6));
            f(tok.0, null(), &mut name_ptr)
        };
        let name = if HRESULT(name_hr).is_ok() {
            unsafe { co_task_mem_wide_to_string(name_ptr) }
        } else {
            id.rsplit('\\').next().unwrap_or(&id).to_string()
        };

        out.push((TtsVoiceInfo { id, name }, tok));
    }
    Ok(out)
}

/// Native Windows 11 speech synthesis backend using COM SAPI5 (`ISpVoice`).
pub struct WinSapiTts {
    voice: ComPtr,
}

impl WinSapiTts {
    pub fn new() -> Result<Self, TtsError> {
        crate::win::init().map_err(TtsError::ProviderUnavailable)?;
        // SAFETY: COM MTA initialized above.
        let voice = unsafe { create_com(&CLSID_SP_VOICE, &IID_ISP_VOICE, "CoCreateInstance(SpVoice)")? };
        Ok(WinSapiTts { voice })
    }

    fn purge_now(&mut self) -> Result<(), TtsError> {
        let empty = to_wide_null("");
        // SAFETY: `Speak("", SPF_ASYNC | SPF_PURGEBEFORESPEAK | SPF_IS_NOT_XML, NULL)` stops SAPI playback immediately.
        let hr: i32 = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const u16, u32, *mut u32) -> i32 =
                std::mem::transmute(self.voice.vtable_slot(20));
            f(
                self.voice.0,
                empty.as_ptr(),
                SPF_ASYNC | SPF_PURGEBEFORESPEAK | SPF_IS_NOT_XML,
                null_mut(),
            )
        };
        if let Err(err) = HRESULT(hr).ok() {
            return Err(map_sapi_hr_to_tts_error(err.code(), "ISpVoice::Speak(purge)"));
        }
        Ok(())
    }
}

impl Drop for WinSapiTts {
    fn drop(&mut self) {
        let _ = self.purge_now();
    }
}

impl TtsBackend for WinSapiTts {
    fn list_voices(&self) -> Result<Vec<TtsVoiceInfo>, TtsError> {
        crate::win::init().map_err(TtsError::ProviderUnavailable)?;
        // SAFETY: enumerates local SAPI5 voice tokens cleanly without playback.
        let pairs = unsafe { enum_voice_tokens()? };
        Ok(pairs.into_iter().map(|(info, _)| info).collect())
    }

    fn speak(
        &mut self,
        req: &TtsRequest,
        cfg: &TtsConfig,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<TtsResult, TtsError> {
        if cfg.provider != TtsProviderKind::WindowsNative {
            return Err(TtsError::InvalidConfig(
                "WinSapiTts requires TtsProviderKind::WindowsNative".into(),
            ));
        }
        let clean_text = validate_tts_call(req, cfg, &[])?;
        if clean_text.contains('\0') {
            return Err(TtsError::PlaybackFailed(
                "TTS input contained interior NUL byte".into(),
            ));
        }
        if is_cancelled() {
            return Err(TtsError::Cancelled);
        }

        let mut selected_voice: Option<String> = None;
        let requested_voice = req.voice_override.as_deref().or(cfg.voice.as_deref());
        if let Some(target_voice) = requested_voice {
            let needle = target_voice.trim().to_ascii_lowercase();
            // SAFETY: reads local voice tokens and selects matching voice on `ISpVoice::SetVoice` (slot 18).
            let pairs = unsafe { enum_voice_tokens()? };
            let found = pairs
                .into_iter()
                .find(|(info, _)| {
                    info.name.to_ascii_lowercase().contains(&needle)
                        || info.id.to_ascii_lowercase().contains(&needle)
                })
                .ok_or_else(|| {
                    TtsError::VoiceUnavailable(format!("no installed SAPI voice matched {target_voice:?}"))
                })?;
            let hr: i32 = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 =
                    std::mem::transmute(self.voice.vtable_slot(18));
                f(self.voice.0, found.1.0)
            };
            if let Err(err) = HRESULT(hr).ok() {
                return Err(map_sapi_hr_to_tts_error(err.code(), "ISpVoice::SetVoice"));
            }
            selected_voice = Some(found.0.name);
        }

        let rate_adj = rate_to_sapi_adjust(req.rate_override.unwrap_or(cfg.rate));
        // ISpVoice::SetRate (slot 28)
        let rate_hr: i32 = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, i32) -> i32 =
                std::mem::transmute(self.voice.vtable_slot(28));
            f(self.voice.0, rate_adj)
        };
        if let Err(err) = HRESULT(rate_hr).ok() {
            return Err(map_sapi_hr_to_tts_error(err.code(), "ISpVoice::SetRate"));
        }

        let vol = u16::from(req.volume_override.unwrap_or(cfg.volume).min(100));
        // ISpVoice::SetVolume (slot 30)
        let vol_hr: i32 = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, u16) -> i32 =
                std::mem::transmute(self.voice.vtable_slot(30));
            f(self.voice.0, vol)
        };
        if let Err(err) = HRESULT(vol_hr).ok() {
            return Err(map_sapi_hr_to_tts_error(err.code(), "ISpVoice::SetVolume"));
        }

        let wide = to_wide_null(&clean_text);
        let start = Instant::now();
        // ISpVoice::Speak (slot 20) — plain literal text (no XML/SSML), async & purge prior utterance.
        let speak_hr: i32 = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const u16, u32, *mut u32) -> i32 =
                std::mem::transmute(self.voice.vtable_slot(20));
            f(
                self.voice.0,
                wide.as_ptr(),
                SPF_ASYNC | SPF_PURGEBEFORESPEAK | SPF_IS_NOT_XML,
                null_mut(),
            )
        };
        if let Err(err) = HRESULT(speak_hr).ok() {
            return Err(map_sapi_hr_to_tts_error(err.code(), "ISpVoice::Speak"));
        }

        if req.wait_for_completion {
            loop {
                if is_cancelled() {
                    let _ = self.purge_now();
                    return Err(TtsError::Cancelled);
                }
                if start.elapsed() > cfg.timeout {
                    let _ = self.purge_now();
                    return Err(TtsError::Timeout(format!(
                        "SAPI playback exceeded {:.1}s",
                        cfg.timeout.as_secs_f64()
                    )));
                }
                // ISpVoice::WaitUntilDone (slot 32): S_OK = finished, S_FALSE = still speaking.
                let wait_hr: i32 = unsafe {
                    let f: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
                        std::mem::transmute(self.voice.vtable_slot(32));
                    f(self.voice.0, 40)
                };
                if wait_hr == 0 {
                    break;
                }
                if wait_hr != 1 {
                    let _ = self.purge_now();
                    return Err(map_sapi_hr_to_tts_error(HRESULT(wait_hr), "ISpVoice::WaitUntilDone"));
                }
            }
        }

        Ok(TtsResult {
            spoken: true,
            spoken_text: clean_text,
            provider: cfg.provider.as_str().into(),
            voice_used: selected_voice,
            duration_ms: start.elapsed().as_millis() as u64,
            fallback_reason: None,
        })
    }

    fn stop(&mut self) -> Result<(), TtsError> {
        self.purge_now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sapi_tts_rate_mapping_error_mapping_and_voice_enumeration_work_without_audio_noise() {
        assert_eq!(rate_to_sapi_adjust(0.5), -10);
        assert_eq!(rate_to_sapi_adjust(1.0), 0);
        assert_eq!(rate_to_sapi_adjust(1.5), 5);
        assert_eq!(rate_to_sapi_adjust(2.0), 10);

        assert!(matches!(
            map_sapi_hr_to_tts_error(HRESULT(SPERR_NOT_FOUND_CODE), "SetVoice"),
            TtsError::VoiceUnavailable(_)
        ));
        assert!(matches!(
            map_sapi_hr_to_tts_error(HRESULT(SPERR_NO_AUDIO_DRIVER_CODE), "Speak"),
            TtsError::AudioDeviceUnavailable(_)
        ));

        let mut tts = WinSapiTts::new().expect("SAPI SpVoice initializes on Windows 11");
        let voices = tts.list_voices().expect("enumerate SAPI voice tokens");
        assert!(!voices.is_empty(), "Windows 11 should expose at least one SAPI5 voice");

        // Disabled TTS, missing voice, and stop work safely without playing speaker sound.
        let disabled = TtsConfig::disabled();
        assert!(matches!(
            tts.speak(&TtsRequest::new("Hello"), &disabled, &mut || false),
            Err(TtsError::Disabled)
        ));

        let bad_voice = TtsConfig {
            voice: Some("NonExistentFreefallVoiceXYZ".into()),
            ..Default::default()
        };
        assert!(matches!(
            tts.speak(&TtsRequest::new("Hello"), &bad_voice, &mut || false),
            Err(TtsError::VoiceUnavailable(_))
        ));

        // PERF-01: non-blocking async playback returns immediately and purge cleanly stops it.
        let quiet_cfg = TtsConfig {
            volume: 0,
            ..Default::default()
        };
        let mut async_req = TtsRequest::new("Non-blocking SAPI verification sentence.");
        async_req.wait_for_completion = false;
        let t0 = Instant::now();
        let spoken = tts.speak(&async_req, &quiet_cfg, &mut || false).unwrap();
        assert!(spoken.spoken);
        assert!(t0.elapsed() < std::time::Duration::from_millis(800));
        tts.stop().unwrap();
    }
}
