//! Per-user Windows Credential Manager storage for AI provider API keys.
//!
//! Uses standard `advapi32.dll` generic credentials (`CRED_TYPE_GENERIC` with
//! `CRED_PERSIST_LOCAL_MACHINE`), which store secrets per-user encrypted via
//! Windows DPAPI without requiring administrator privileges or external crates.

use std::ffi::c_void;
use std::ptr;

use freefall_client_core::ai_provider::{AiProviderKind, ApiKey};
use freefall_client_core::setup_profile::CredentialStore;

const CRED_TYPE_GENERIC: u32 = 1;
const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
const ERROR_NOT_FOUND: i32 = 1168;
const DEFAULT_TARGET_PREFIX: &str = "freefall/windows/";
const MAX_CRED_BLOB_BYTES: usize = 4096;

#[repr(C)]
#[derive(Copy, Clone)]
struct FileTime {
    low_date_time: u32,
    high_date_time: u32,
}

#[repr(C)]
struct CredentialW {
    flags: u32,
    cred_type: u32,
    target_name: *mut u16,
    comment: *mut u16,
    last_written: FileTime,
    credential_blob_size: u32,
    credential_blob: *mut u8,
    persist: u32,
    attribute_count: u32,
    attributes: *mut c_void,
    target_alias: *mut u16,
    user_name: *mut u16,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
    fn CredReadW(
        target_name: *const u16,
        cred_type: u32,
        flags: u32,
        credential: *mut *mut CredentialW,
    ) -> i32;
    fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
    fn CredFree(buffer: *const c_void);
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    wide
}

fn zero_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: volatile write to owned mutable slice prevents dead-store elimination.
        unsafe { ptr::write_volatile(b, 0) };
    }
}

fn zero_u16(buf: &mut [u16]) {
    for w in buf.iter_mut() {
        // SAFETY: volatile write to owned mutable slice prevents dead-store elimination.
        unsafe { ptr::write_volatile(w, 0) };
    }
}

struct ZeroString(String);

impl Drop for ZeroString {
    fn drop(&mut self) {
        // SAFETY: String's backing buffer is overwritten cleanly before Vec drops it.
        unsafe { zero_bytes(self.0.as_bytes_mut()) };
    }
}

/// Per-user Windows Credential Manager backend for AI API keys.
#[derive(Debug, Clone)]
pub struct WinCredStore {
    target_prefix: String,
}

impl Default for WinCredStore {
    fn default() -> Self {
        Self::new()
    }
}

impl WinCredStore {
    pub fn new() -> Self {
        Self {
            target_prefix: DEFAULT_TARGET_PREFIX.to_string(),
        }
    }

    /// Construct a store with a custom target prefix (used by unit tests so host
    /// user credentials are never modified).
    pub fn with_target_prefix(prefix: impl Into<String>) -> Self {
        Self {
            target_prefix: prefix.into(),
        }
    }

    pub fn target_name(&self, provider: AiProviderKind) -> String {
        format!("{}{}", self.target_prefix, provider.primary_env_var())
    }
}

impl CredentialStore for WinCredStore {
    fn backend_name(&self) -> &'static str {
        "Windows Credential Manager"
    }

    fn load_secret(&self, provider: AiProviderKind) -> Result<Option<ApiKey>, String> {
        let target_wide = to_wide_nul(&self.target_name(provider));
        let mut raw_cred: *mut CredentialW = ptr::null_mut();

        // SAFETY: target_wide is NUL-terminated UTF-16; raw_cred receives an OS buffer freed with CredFree.
        let ok = unsafe {
            CredReadW(
                target_wide.as_ptr(),
                CRED_TYPE_GENERIC,
                0,
                &mut raw_cred,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND) {
                return Ok(None);
            }
            return Err(format!(
                "failed to read {} credential from Windows Credential Manager (os error {:?})",
                provider.as_str(),
                err.raw_os_error()
            ));
        }
        if raw_cred.is_null() {
            return Ok(None);
        }

        let decode_result = (|| -> Result<Option<ApiKey>, String> {
            // SAFETY: raw_cred is non-null from a successful CredReadW call until CredFree below.
            let cred = unsafe { &*raw_cred };
            let len = cred.credential_blob_size as usize;
            if len == 0 || cred.credential_blob.is_null() {
                return Ok(None);
            }
            if len > MAX_CRED_BLOB_BYTES {
                return Err(format!(
                    "stored {} credential exceeds maximum allowed size ({MAX_CRED_BLOB_BYTES} bytes)",
                    provider.as_str()
                ));
            }
            // SAFETY: CredReadW guarantees credential_blob spans credential_blob_size readable bytes.
            let blob = unsafe { std::slice::from_raw_parts(cred.credential_blob, len) };

            let decoded = if len % 2 == 0 {
                let mut units = Vec::with_capacity(len / 2);
                for chunk in blob.chunks_exact(2) {
                    units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
                }
                while units.last() == Some(&0) {
                    units.pop();
                }
                let text = String::from_utf16(&units).map_err(|_| {
                    format!(
                        "stored {} credential in Windows Credential Manager is not valid UTF-16",
                        provider.as_str()
                    )
                })?;
                zero_u16(&mut units);
                ZeroString(text)
            } else {
                let text = std::str::from_utf8(blob).map_err(|_| {
                    format!(
                        "stored {} credential in Windows Credential Manager is not valid UTF-8",
                        provider.as_str()
                    )
                })?;
                ZeroString(text.to_string())
            };

            let key = ApiKey::new(decoded.0.as_str())
                .map_err(|_| format!("stored {} credential is malformed", provider.as_str()))?;
            Ok(Some(key))
        })();

        // SAFETY: raw_cred was allocated by CredReadW and is freed exactly once here.
        unsafe { CredFree(raw_cred as *const c_void) };
        decode_result
    }

    fn save_secret(&mut self, provider: AiProviderKind, key: &ApiKey) -> Result<(), String> {
        let mut target_wide = to_wide_nul(&self.target_name(provider));
        let mut user_wide = to_wide_nul(provider.primary_env_var());
        let mut comment_wide = to_wide_nul("Freefall Windows AI provider API key");
        let mut blob: Vec<u8> = key
            .as_str()
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        if blob.len() > MAX_CRED_BLOB_BYTES {
            zero_bytes(&mut blob);
            return Err("API key exceeds maximum Windows Credential Manager blob size".into());
        }

        let cred = CredentialW {
            flags: 0,
            cred_type: CRED_TYPE_GENERIC,
            target_name: target_wide.as_mut_ptr(),
            comment: comment_wide.as_mut_ptr(),
            last_written: FileTime {
                low_date_time: 0,
                high_date_time: 0,
            },
            credential_blob_size: blob.len() as u32,
            credential_blob: blob.as_mut_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: ptr::null_mut(),
            target_alias: ptr::null_mut(),
            user_name: user_wide.as_mut_ptr(),
        };

        // SAFETY: all pointers inside `cred` remain valid and aligned for the duration of CredWriteW.
        let ok = unsafe { CredWriteW(&cred, 0) };
        zero_bytes(&mut blob);
        zero_u16(&mut target_wide);
        zero_u16(&mut user_wide);

        if ok == 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "failed to save {} credential to Windows Credential Manager (os error {:?})",
                provider.as_str(),
                err.raw_os_error()
            ));
        }
        Ok(())
    }

    fn delete_secret(&mut self, provider: AiProviderKind) -> Result<(), String> {
        let target_wide = to_wide_nul(&self.target_name(provider));
        // SAFETY: target_wide is NUL-terminated UTF-16.
        let ok = unsafe { CredDeleteW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND) {
                return Ok(());
            }
            return Err(format!(
                "failed to remove {} credential from Windows Credential Manager (os error {:?})",
                provider.as_str(),
                err.raw_os_error()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CleanupCred(String, AiProviderKind);
    impl Drop for CleanupCred {
        fn drop(&mut self) {
            let mut s = WinCredStore::with_target_prefix(self.0.clone());
            let _ = s.delete_secret(self.1);
        }
    }

    #[test]
    fn win_cred_store_round_trips_and_deletes_without_touching_prod_targets() {
        let prefix = format!("freefall/windows-unit-test-{}/", std::process::id());
        let _guard = CleanupCred(prefix.clone(), AiProviderKind::OpenAi);
        let mut store = WinCredStore::with_target_prefix(prefix);

        assert!(store.load_secret(AiProviderKind::OpenAi).unwrap().is_none());
        let secret = ApiKey::new("sk-wincred-test-value-12345").unwrap();
        store.save_secret(AiProviderKind::OpenAi, &secret).unwrap();

        let loaded = store
            .load_secret(AiProviderKind::OpenAi)
            .unwrap()
            .expect("saved secret should load back");
        assert_eq!(loaded.as_str(), "sk-wincred-test-value-12345");

        store.delete_secret(AiProviderKind::OpenAi).unwrap();
        assert!(store.load_secret(AiProviderKind::OpenAi).unwrap().is_none());
    }
}
