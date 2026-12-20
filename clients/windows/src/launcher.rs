//! Safe Windows application name validation and binary lookup (OS-neutral).
//!
//! Only plain application names or `.exe` filenames are accepted: no shell
//! metacharacters, command flags, URLs, UNC shares, path traversal, or script
//! extensions (`.bat`, `.cmd`, `.ps1`, `.vbs`, `.hta`, etc.). Binaries are
//! resolved strictly from explicit trusted directories (never CWD).

use std::path::{Path, PathBuf};

const FORBIDDEN_CHARS: [char; 16] = [
    '&', '|', ';', '<', '>', '^', '%', '$', '`', '"', '\'', '(', ')', '{', '}', '*',
];

const BLOCKED_EXTENSIONS: [&str; 14] = [
    ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".reg",
];

const BLOCKED_STEMS: [&str; 16] = [
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "msiexec",
    "reg",
    "schtasks",
    "bash",
    "sh",
    "wmic",
];

const ALIASES: &[(&str, &str)] = &[
    ("calculator", "calc.exe"),
    ("calc", "calc.exe"),
    ("notepad", "notepad.exe"),
    ("paint", "mspaint.exe"),
    ("mspaint", "mspaint.exe"),
    ("file explorer", "explorer.exe"),
    ("explorer", "explorer.exe"),
    ("task manager", "taskmgr.exe"),
    ("wordpad", "wordpad.exe"),
    ("snipping tool", "snippingtool.exe"),
];

/// Validate a user/model-provided application name and return its sanitized
/// normalized stem (without path components or `.exe`).
pub fn validate_app_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("bad_command: empty or oversized application name".into());
    }
    if trimmed.chars().any(|c| c.is_control() || FORBIDDEN_CHARS.contains(&c)) {
        return Err("bad_command: disallowed characters in application name".into());
    }
    if trimmed.contains("://")
        || trimmed.contains('\\')
        || trimmed.contains('/')
        || trimmed.contains(':')
        || trimmed.contains("..")
    {
        return Err("bad_command: application name cannot contain paths, drives, or URLs".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    if BLOCKED_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
        return Err("bad_command: script or installer extensions cannot be launched".into());
    }
    let stem = trimmed
        .strip_suffix(".exe")
        .or_else(|| trimmed.strip_suffix(".EXE"))
        .unwrap_or(trimmed);
    if stem.is_empty() || stem.ends_with('.') || stem.starts_with('.') {
        return Err("bad_command: invalid application name".into());
    }
    if BLOCKED_STEMS.contains(&stem.to_ascii_lowercase().as_str()) {
        return Err("bad_command: shell or script-host executables cannot be launched".into());
    }
    if !stem
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
    {
        return Err("bad_command: unsupported characters in application name".into());
    }
    Ok(stem.to_string())
}

/// Map a validated app name or friendly alias to its `.exe` filename.
pub fn canonical_exe_name(stem: &str) -> String {
    let lower = stem.trim().to_ascii_lowercase();
    if let Some((_, exe)) = ALIASES.iter().find(|(alias, _)| *alias == lower) {
        return (*exe).to_string();
    }
    let base = stem.strip_suffix(".exe").unwrap_or(stem);
    format!("{base}.exe")
}

/// Locate `<exe_name>` inside explicit non-symlink absolute trusted directories only.
pub fn find_executable(exe_name: &str, trusted_dirs: &[PathBuf]) -> Option<PathBuf> {
    let low = exe_name.trim().to_ascii_lowercase();
    if low.is_empty()
        || low.contains(['\\', '/', ':'])
        || low.contains("..")
        || !low.ends_with(".exe")
        || BLOCKED_EXTENSIONS.iter().any(|ext| low.ends_with(ext))
    {
        return None;
    }
    let stem = low.strip_suffix(".exe").unwrap_or(&low);
    if stem.is_empty() || BLOCKED_STEMS.contains(&stem) {
        return None;
    }
    for dir in trusted_dirs {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        let Ok(dmeta) = std::fs::symlink_metadata(dir) else {
            continue;
        };
        if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
            continue;
        }
        let candidate = dir.join(exe_name);
        if matches_regular_exe(&candidate, exe_name) {
            return Some(candidate);
        }
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if matches_regular_exe(&p, exe_name) {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn matches_regular_exe(path: &Path, expected_name: &str) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(expected_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_shell_metacharacters_paths_urls_and_scripts() {
        for bad in [
            "",
            "   ",
            "notepad & calc",
            "notepad | whoami",
            "notepad; calc",
            "cmd.exe /c dir",
            "powershell",
            r"..\system32\cmd.exe",
            r"\\server\share\app.exe",
            "https://example.invalid",
            "ms-settings:privacy",
            "script.bat",
            "run.cmd",
            "payload.ps1",
            "evil.hta",
            "foo\nbar",
        ] {
            assert!(validate_app_name(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn maps_aliases_and_finds_regular_exe_in_trusted_dir_only() {
        assert_eq!(validate_app_name("Notepad.exe").unwrap(), "Notepad");
        assert_eq!(canonical_exe_name("Calculator"), "calc.exe");
        assert_eq!(canonical_exe_name("freefall-fixture"), "freefall-fixture.exe");

        let dir = std::env::temp_dir().join(format!("freefall-launcher-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("DemoApp.exe");
        std::fs::write(&exe, b"MZ").unwrap();

        let found = find_executable("demoapp.exe", std::slice::from_ref(&dir)).unwrap();
        assert_eq!(std::fs::canonicalize(&found).unwrap(), std::fs::canonicalize(&exe).unwrap());
        // Relative dirs, blocked shells, missing targets, and path traversal are rejected.
        assert!(find_executable("demoapp.exe", &[PathBuf::from(".")]).is_none());
        std::fs::write(dir.join("cmd.exe"), b"MZ").unwrap();
        assert!(find_executable("cmd.exe", std::slice::from_ref(&dir)).is_none());
        assert!(find_executable("missing-app.exe", std::slice::from_ref(&dir)).is_none());
        assert!(find_executable("..\\DemoApp.exe", std::slice::from_ref(&dir)).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
