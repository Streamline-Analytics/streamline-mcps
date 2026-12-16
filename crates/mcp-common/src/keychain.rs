use anyhow::{Context, Result, bail};
use std::io::Write;
use std::process::{Command, Stdio};

/// Apple's `/usr/bin/security -i` has a fixed 4096-byte line buffer (`MAX_LINE_LENGTH`).
/// Hex-encoding doubles byte length, so keeping each chunk <= 1400 bytes guarantees
/// every `add-generic-password ... -X <hex>` line stays well under 3000 bytes.
const MAX_CHUNK_BYTES: usize = 1400;
const CHUNK_MAGIC: &str = "chunked:v1:";

/// Escape a string as a single quoted token for macOS `security -i` stdin.
fn security_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn build_chunks(secret: &[u8]) -> Vec<Vec<u8>> {
    if secret.len() <= MAX_CHUNK_BYTES {
        return vec![secret.to_vec()];
    }
    let parts: Vec<&[u8]> = secret.chunks(MAX_CHUNK_BYTES).collect();
    let header = format!("{CHUNK_MAGIC}{}:", parts.len());
    let mut out = Vec::with_capacity(parts.len() + 1);
    // Keep chunk 0 strictly metadata-only (tiny) so byte boundaries never split UTF-8
    // or exceed MAX_CHUNK_BYTES, and store raw data slices in #1..=#N.
    out.push(header.into_bytes());
    for part in parts {
        out.push(part.to_vec());
    }
    out
}

fn run_security_save_single(service: &str, account: &str, bytes: &[u8]) -> Result<()> {
    let hex_secret = hex_encode(bytes);
    let cmd_line = format!(
        "add-generic-password -U -s {} -a {} -X {}\n",
        security_quote(service),
        security_quote(account),
        hex_secret
    );

    let mut child = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn /usr/bin/security -i")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(cmd_line.as_bytes())?;
    }

    let out = child.wait_with_output()?;
    if !out.status.success() {
        // Never echo raw stderr from `security -i` because it can reflect stdin tokens.
        bail!("Keychain save failed for service={service} ({})", out.status);
    }
    Ok(())
}

fn load_single_raw(service: &str, account: &str) -> Result<Vec<u8>> {
    let out = Command::new("/usr/bin/security")
        .args([
            "find-generic-password",
            "-s",
            service,
            "-a",
            account,
            "-w",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .context("failed to run /usr/bin/security")?;

    if !out.status.success() {
        bail!("Keychain item not found for service={service}");
    }

    let raw = String::from_utf8(out.stdout)?.trim().to_string();
    if !raw.starts_with('{')
        && !raw.starts_with(CHUNK_MAGIC)
        && !raw.is_empty()
        && raw.len() % 2 == 0
        && raw.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let bytes: Result<Vec<u8>, _> = (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16))
            .collect();
        if let Ok(b) = bytes {
            return Ok(b);
        }
    }
    Ok(raw.into_bytes())
}

/// Write a secret to macOS Keychain via `security -i` stdin so the secret NEVER
/// appears on the process command line (`ps` / audit logs). Automatically chunks
/// payloads larger than 1400 bytes across `service#1..#N` to stay safely below
/// `/usr/bin/security -i`'s 4096-byte interactive line buffer.
pub fn save_generic_password(service: &str, account: &str, secret: &str) -> Result<()> {
    let chunks = build_chunks(secret.as_bytes());
    if chunks.len() == 1 {
        return run_security_save_single(service, account, &chunks[0]);
    }
    // Write data chunks first, then update the manifest entry last so readers never see partial state.
    for (idx, part) in chunks.iter().enumerate().skip(1) {
        let part_service = format!("{service}#{idx}");
        run_security_save_single(&part_service, account, part)?;
    }
    run_security_save_single(service, account, &chunks[0])
}

/// Read a secret from macOS Keychain, reassembling chunked entries transparently
/// and decoding hex-encoded blobs that `security find-generic-password -w` emits.
pub fn load_generic_password(service: &str, account: &str) -> Result<String> {
    let first = load_single_raw(service, account)?;
    if let Ok(header) = std::str::from_utf8(&first) {
        if let Some(rest) = header.strip_prefix(CHUNK_MAGIC) {
            let count: usize = rest
                .trim_end_matches(':')
                .parse()
                .map_err(|_| anyhow::anyhow!("Corrupt chunked Keychain header for {service}"))?;
            if count == 0 || count > 64 {
                bail!("Invalid chunk count {count} for Keychain service={service}");
            }
            let mut combined = Vec::with_capacity(count * MAX_CHUNK_BYTES);
            for idx in 1..=count {
                let part_service = format!("{service}#{idx}");
                let part = load_single_raw(&part_service, account)?;
                combined.extend_from_slice(&part);
            }
            return String::from_utf8(combined)
                .map_err(|_| anyhow::anyhow!("Keychain item for {service} is not valid UTF-8"));
        }
    }
    String::from_utf8(first)
        .map_err(|_| anyhow::anyhow!("Keychain item for {service} is not valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_special_chars() {
        assert_eq!(security_quote("abc"), "\"abc\"");
        assert_eq!(security_quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
    }

    #[test]
    fn chunks_large_secrets_safely_under_line_limit() {
        let small = b"short-secret";
        assert_eq!(build_chunks(small).len(), 1);

        let large = vec![b'x'; 4500];
        let chunks = build_chunks(&large);
        assert_eq!(chunks[0], b"chunked:v1:4:");
        assert_eq!(chunks.len(), 5);
        for c in &chunks {
            assert!(c.len() <= MAX_CHUNK_BYTES);
        }
        let reassembled: Vec<u8> = chunks[1..].concat();
        assert_eq!(reassembled, large);
    }
}
