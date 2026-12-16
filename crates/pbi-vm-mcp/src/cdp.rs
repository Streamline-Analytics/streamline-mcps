use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use mcp_common::{read_mcp_message, write_ndjson};
use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

const DEFAULT_REMOTE_QA_CMD: &str = r#""C:\Program Files\nodejs\node.exe" C:\Tools\pbi-qa\pbi-qa-cdp.mjs mcp"#;
const ALT_RUST_QA_CMD: &str = r"C:\Tools\pbi-qa\pbi-qa.exe mcp";
const MAX_SCREENSHOT_B64: usize = 14 * 1024 * 1024;
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
static SHOT_SEQ: AtomicU64 = AtomicU64::new(1);

fn remote_qa_cmd() -> Result<&'static str> {
    // Allowlist only known safe remote backends — prevents env-poisoning shell injection
    match std::env::var("PBI_VM_QA_BACKEND").ok().as_deref() {
        None | Some("") | Some("node") => Ok(DEFAULT_REMOTE_QA_CMD),
        Some("rust") => Ok(ALT_RUST_QA_CMD),
        Some(other) => bail!("Invalid PBI_VM_QA_BACKEND={other:?} (expected 'node' or 'rust')"),
    }
}

fn eval_allowed() -> bool {
    std::env::var("PBI_QA_ALLOW_EVAL")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn is_idempotent_op(op: &str) -> bool {
    matches!(
        op,
        "pages" | "status" | "wait_pages" | "scan_errors" | "cards" | "read" | "visuals" | "matrix" | "table" | "slicers" | "digest" | "screenshot"
    )
}

fn screenshot_base_dir() -> Result<PathBuf> {
    let base = if let Ok(custom) = std::env::var("PBI_QA_OUTPUT_DIR") {
        if !custom.trim().is_empty() {
            PathBuf::from(custom)
        } else {
            default_screenshot_dir()?
        }
    } else {
        default_screenshot_dir()?
    };
    std::fs::create_dir_all(&base)?;
    let _ = std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700));
    Ok(base.canonicalize()?)
}

fn ssh_host() -> String {
    std::env::var("PBI_VM_SSH_HOST")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "pbi-vm".to_string())
}

fn default_screenshot_dir() -> Result<PathBuf> {
    let home = std::env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("HOME is not set"))?;
    Ok(PathBuf::from(home).join(".cache/pbi-qa"))
}

fn safe_write_png(requested: Option<&str>, b64: &str) -> Result<(PathBuf, usize)> {
    if b64.len() > MAX_SCREENSHOT_B64 {
        bail!("Screenshot exceeds maximum allowed size (~10.5 MiB)");
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64)?;
    if bytes.len() < 8 || &bytes[..8] != PNG_MAGIC {
        bail!("Remote screenshot payload is not a valid PNG");
    }

    let base = screenshot_base_dir()?;
    let target = if let Some(req) = requested.filter(|s| !s.trim().is_empty()) {
        let p = Path::new(req.trim());
        let resolved = if p.is_absolute() {
            let parent = p
                .parent()
                .ok_or_else(|| anyhow!("Invalid screenshot output_path"))?;
            let fname = p
                .file_name()
                .ok_or_else(|| anyhow!("Screenshot output_path missing filename"))?;
            let canon_parent = parent
                .canonicalize()
                .map_err(|_| anyhow!("Screenshot output_path must be inside {}", base.display()))?;
            if !canon_parent.starts_with(&base) {
                bail!("Screenshot output_path must be inside {} (or pass a plain .png filename)", base.display());
            }
            canon_parent.join(fname)
        } else {
            for comp in p.components() {
                if !matches!(comp, Component::Normal(_)) {
                    bail!("Screenshot output_path cannot contain traversal components: {req:?}");
                }
            }
            base.join(p)
        };
        if !resolved
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("png"))
        {
            bail!("Screenshot output_path must end with .png");
        }
        resolved
    } else {
        let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let seq = SHOT_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        base.join(format!("pbi-qa-{ts}-{pid}-{seq}.png"))
    };

    if let Some(parent) = target.parent() {
        if parent != base {
            std::fs::create_dir_all(parent)?;
            let canon_p = parent.canonicalize()?;
            if !canon_p.starts_with(&base) {
                bail!("Screenshot directory escapes {}", base.display());
            }
        }
    }

    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&target)
        .with_context(|| format!("Failed to create new PNG at {} (refusing to overwrite existing file/symlink)", target.display()))?;
    f.write_all(&bytes)?;
    f.flush()?;
    Ok((target, bytes.len()))
}

/// Public MCP tool definition for `canvas_qa`.
pub fn tool_def() -> Value {
    let mut ops = vec![
        "pages", "status", "wait_pages", "goto", "sweep", "scan_errors", "digest",
        "cards", "visuals", "matrix", "slicers", "set_slicer",
        "fire_bookmark", "cross_filter", "hover", "click", "deselect",
        "screenshot", "close", "reopen",
    ];
    if eval_allowed() {
        ops.push("eval");
    }
    json!({
        "name": "canvas_qa",
        "description": "QA the live Power BI Desktop report canvas on a Windows VM over WebView2 CDP (zero Playwright/scp). Supports `reopen` (close without saving + relaunch + wait_pages) and `close`. Screenshots save inside ~/.cache/pbi-qa/.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "operation": { "type": "string", "enum": ops },
                "target": { "type": "string", "description": "Page name (goto), text/label (set_slicer/fire_bookmark/cross_filter/hover/click), filter substring (cards), title hint (matrix), or VM .pbip/.pbix path (reopen; optional to reload last file)" },
                "ctrl": { "type": "boolean", "description": "Hold Ctrl during click (fire_bookmark always uses Ctrl)" },
                "output_path": { "type": "string", "description": "Optional .png filename (saved inside ~/.cache/pbi-qa/)" },
                "timeout_secs": { "type": "integer", "description": "Max wait seconds for wait_pages (default 60)" }
            },
            "required": ["operation"]
        }
    })
}

struct QaSession {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl QaSession {
    async fn spawn(pid_slot: &AtomicU32) -> Result<Self> {
        let qa_cmd = remote_qa_cmd()?;
        let host = ssh_host();
        let mut child = Command::new("/usr/bin/ssh")
            .args([
                "-T",
                "-o", "ConnectTimeout=15",
                "-o", "ServerAliveInterval=30",
                "-o", "ServerAliveCountMax=3",
                "-o", "TCPKeepAlive=yes",
                "-o", "BatchMode=yes",
                "-o", "ForwardAgent=no",
                "-o", "ForwardX11=no",
                "-o", "ClearAllForwardings=yes",
                "--",
                &host,
                qa_cmd,
            ])
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("failed to spawn ssh pbi-vm canvas_qa bridge")?;

        if let Some(pid) = child.id() {
            pid_slot.store(pid, Ordering::SeqCst);
        }

        let stdin = child.stdin.take().ok_or_else(|| anyhow!("missing pbi-qa stdin"))?;
        let stdout = BufReader::new(child.stdout.take().ok_or_else(|| anyhow!("missing pbi-qa stdout"))?);

        // Drain stderr continuously so the pipe buffer can NEVER fill and deadlock SSH/Node
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut br = BufReader::new(stderr);
                let mut buf = Vec::new();
                while let Ok(n) = br.read_until(b'\n', &mut buf).await {
                    if n == 0 {
                        break;
                    }
                    eprint!("pbi-qa-stderr: {}", String::from_utf8_lossy(&buf));
                    buf.clear();
                }
            });
        }

        let mut sess = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };

        let init_resp = sess
            .rpc(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "pbi-vm-mcp", "version": "0.1" }
                }),
                Duration::from_secs(20),
            )
            .await?;
        if init_resp.get("error").is_some() {
            bail!("pbi-qa initialize failed: {init_resp}");
        }
        write_ndjson(
            &mut sess.stdin,
            &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        )
        .await?;

        Ok(sess)
    }

    async fn rpc(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let expected_id = json!(id);
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        write_ndjson(&mut self.stdin, &req).await?;

        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                bail!("pbi-qa {method} timed out after {}s", timeout.as_secs());
            }
            let msg = tokio::time::timeout(rem, read_mcp_message(&mut self.stdout))
                .await
                .map_err(|_| anyhow!("pbi-qa {method} timed out after {}s", timeout.as_secs()))??
                .ok_or_else(|| anyhow!("pbi-qa SSH stdio closed unexpectedly"))?;
            // Skip stray notifications and require matching response id
            if msg.get("id") == Some(&expected_id) {
                return Ok(msg);
            }
        }
    }
}

#[derive(Clone)]
pub struct QaBridge {
    sess: Arc<Mutex<Option<QaSession>>>,
    active_pid: Arc<AtomicU32>,
}

impl QaBridge {
    pub fn new() -> Self {
        Self {
            sess: Arc::new(Mutex::new(None)),
            active_pid: Arc::new(AtomicU32::new(0)),
        }
    }

    /// Immediately terminate the remote SSH child without blocking up to 300s on an active RPC.
    pub async fn shutdown(&self) {
        let pid = self.active_pid.swap(0, Ordering::SeqCst);
        if pid > 0 {
            unsafe extern "C" {
                fn kill(pid: i32, sig: i32) -> i32;
            }
            unsafe {
                kill(pid as i32, 15); // SIGTERM
            }
        }
        if let Ok(mut guard) = self.sess.try_lock() {
            if let Some(mut s) = guard.take() {
                let _ = s.child.kill().await;
            }
        }
    }

    pub async fn execute(&self, args: &Value) -> Result<Value> {
        let op_raw = args
            .get("operation")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("operation is required"))?;
        let op = op_raw.replace('-', "_");

        if op == "eval" && !eval_allowed() {
            bail!("operation 'eval' is disabled by default (set PBI_QA_ALLOW_EVAL=1 to opt in)");
        }

        let mut remote_args = args.clone();
        if let Some(obj) = remote_args.as_object_mut() {
            obj.insert("operation".into(), json!(op));
        }

        let requested_out = if op == "screenshot" {
            if let Some(obj) = remote_args.as_object_mut() {
                obj.insert("return_base64".into(), json!(true));
                obj.remove("output_path");
            }
            Some(args.get("output_path").and_then(|v| v.as_str()).map(|s| s.to_string()))
        } else {
            None
        };

        let timeout = match op.as_str() {
            "sweep" | "wait_pages" | "reopen" => Duration::from_secs(300),
            _ => Duration::from_secs(45),
        };

        let max_attempts = if is_idempotent_op(&op) { 2 } else { 1 };
        let mut guard = self.sess.lock().await;
        let mut last_err = None;

        for attempt in 0..max_attempts {
            let need_spawn = match guard.as_mut() {
                None => true,
                Some(s) => s.child.try_wait().ok().flatten().is_some(),
            };
            if need_spawn {
                *guard = Some(QaSession::spawn(&self.active_pid).await?);
            }
            let sess = guard.as_mut().unwrap();
            match sess
                .rpc(
                    "tools/call",
                    json!({ "name": "canvas_qa", "arguments": remote_args }),
                    timeout,
                )
                .await
            {
                Ok(resp) => {
                    if let Some(err) = resp.get("error") {
                        bail!("pbi-qa protocol error: {err}");
                    }
                    let is_err = resp
                        .pointer("/result/isError")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let txt = resp
                        .pointer("/result/content/0/text")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if is_err {
                        bail!("{txt}");
                    }
                    let val: Value = serde_json::from_str(txt).unwrap_or_else(|_| json!({ "raw": txt }));

                    if let Some(req_opt) = requested_out {
                        let b64 = val
                            .get("png_base64")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| anyhow!("Remote pbi-qa screenshot missing png_base64"))?;
                        let (saved, bytes) = safe_write_png(req_opt.as_deref(), b64)?;
                        return Ok(json!({
                            "saved": saved.display().to_string(),
                            "bytes": bytes,
                            "page": val.get("page").cloned().unwrap_or(Value::Null)
                        }));
                    }
                    return Ok(val);
                }
                Err(e) => {
                    self.active_pid.store(0, Ordering::SeqCst);
                    if let Some(mut old) = guard.take() {
                        let _ = old.child.kill().await;
                    }
                    last_err = Some(e);
                    if attempt + 1 < max_attempts {
                        continue;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("pbi-qa execution failed")))
    }
}
