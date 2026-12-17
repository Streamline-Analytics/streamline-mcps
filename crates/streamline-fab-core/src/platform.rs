//! Cross-platform OS helpers:
//! - Browser launch (`%SystemRoot%\System32\rundll32.exe url.dll,FileProtocolHandler` on Windows
//!   so `&` is never split by `cmd.exe` and CWD binary hijacking is impossible)
//! - Cloud CLI resolution (`az.cmd` from absolute `PATH` entries + MSI paths + `CREATE_NO_WINDOW`)

use crate::error::{ErrorCode, FabError, FabResult};
use std::process::{Command, Output};

/// Validate an HTTPS URL (optionally pinned to an exact host) and open it in the default browser.
pub fn open_https_url(url: &str, required_host: Option<&str>) -> FabResult<()> {
    let parsed = url::Url::parse(url)
        .map_err(|_| FabError::new(ErrorCode::InvalidInput, "Invalid URL"))?;
    if parsed.scheme() != "https" {
        return Err(FabError::new(
            ErrorCode::InvalidInput,
            "Refusing to open non-HTTPS URL.",
        ));
    }
    if let Some(expected_host) = required_host {
        if parsed.host_str() != Some(expected_host) {
            return Err(FabError::new(
                ErrorCode::InvalidHostname,
                format!("Refusing to open URL for unexpected host (expected {}).", expected_host),
            ));
        }
    }
    let safe_url = parsed.as_str();
    if safe_url.chars().any(|c| c.is_control()) {
        return Err(FabError::new(
            ErrorCode::InvalidInput,
            "Refusing to open URL containing control characters.",
        ));
    }

    #[cfg(target_os = "macos")]
    let child = Command::new("/usr/bin/open").arg(safe_url).spawn();

    #[cfg(target_os = "windows")]
    let child = {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let rundll = std::path::PathBuf::from(sys_root)
            .join("System32")
            .join("rundll32.exe");
        Command::new(rundll)
            .args(["url.dll,FileProtocolHandler", safe_url])
            .spawn()
    };

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    let child = Command::new("xdg-open").arg(safe_url).spawn();

    match child {
        Ok(mut c) => {
            // Reap the launcher process asynchronously to avoid zombies in REPL/MCP mode.
            std::thread::spawn(move || {
                let _ = c.wait();
            });
            Ok(())
        }
        Err(e) => Err(FabError::new(
            ErrorCode::UnexpectedError,
            format!("Failed opening system browser: {}", e),
        )),
    }
}

/// Ordered absolute CLI candidates for `az` across Windows, macOS, and Linux (never searches CWD).
pub fn az_cli_candidates() -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        let mut out = Vec::new();
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                if !dir.is_absolute() {
                    continue;
                }
                for exe in ["az.cmd", "az.exe"] {
                    let cand = dir.join(exe);
                    if cand.is_file() {
                        out.push(cand.to_string_lossy().into_owned());
                    }
                }
            }
        }
        for fixed in [
            r"C:\Program Files\Microsoft SDKs\Azure\CLI2\wbin\az.cmd",
            r"C:\Program Files (x86)\Microsoft SDKs\Azure\CLI2\wbin\az.cmd",
        ] {
            if std::path::Path::new(fixed).is_file() {
                out.push(fixed.to_string());
            }
        }
        let mut seen = std::collections::HashSet::new();
        out.retain(|p| seen.insert(p.to_ascii_lowercase()));
        out
    }
    #[cfg(not(target_os = "windows"))]
    {
        vec![
            "/opt/homebrew/bin/az".into(),
            "/usr/local/bin/az".into(),
            "/usr/bin/az".into(),
            "az".into(),
        ]
    }
}

/// Run an external CLI without console window flashing on Windows.
pub fn run_cli_output(bin: &str, args: &[&str]) -> std::io::Result<Output> {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_https_url_blocks_http_file_and_wrong_host() {
        assert!(open_https_url("http://login.microsoftonline.com/test", None).is_err());
        assert!(open_https_url("file:///etc/passwd", None).is_err());
        assert!(
            open_https_url("https://evil.example/auth", Some("login.microsoftonline.com")).is_err()
        );
    }
}
