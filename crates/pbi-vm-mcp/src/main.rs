mod cdp;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use mcp_common::{read_mcp_message, write_ndjson};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex, oneshot, watch};

const FAST_TIMEOUT_SECS: u64 = 30;
const LONG_TIMEOUT_SECS: u64 = 600;

const ALLOW_TOOLS: &[&str] = &[
    "connection_operations",
    "dax_query_operations",
    "table_operations",
    "measure_operations",
    "column_operations",
    "model_operations",
    "relationship_operations",
    "database_operations",
    "canvas_qa",
];

fn home_dir() -> Result<PathBuf> {
    let h = std::env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("HOME environment variable is not set"))?;
    Ok(PathBuf::from(h))
}

fn ssh_host() -> String {
    std::env::var("PBI_VM_SSH_HOST")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "pbi-vm".to_string())
}

fn socket_path() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("PBI_VM_DAEMON_SOCK") {
        if !p.trim().is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    Ok(home_dir()?.join(".cache/pbi-vm-mcp/pbi-vm-mcp.sock"))
}

fn timeout_for(msg: &Value) -> Duration {
    if msg.get("method").and_then(|v| v.as_str()) == Some("tools/call") {
        let params = msg.get("params").unwrap_or(&Value::Null);
        let tool = params
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let op = params
            .pointer("/arguments/request/operation")
            .or_else(|| params.pointer("/arguments/operation"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let combined = format!("{tool} {op}");
        for kw in [
            "refresh", "import", "export", "backup", "restore", "deploy", "batch", "execute",
            "evaluate", "query",
        ] {
            if combined.contains(kw) {
                return Duration::from_secs(LONG_TIMEOUT_SECS);
            }
        }
    }
    Duration::from_secs(FAST_TIMEOUT_SECS)
}

// ---------------------------------------------------------------------------
// Response transformer: DAX blob -> text + tool allowlist + schema compactor
// ---------------------------------------------------------------------------

fn blob_to_text(blob: &str, mime: Option<&str>) -> String {
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(blob.trim()) else {
        return blob.to_string();
    };
    let Ok(s) = String::from_utf8(raw.clone()) else {
        return format!(
            "[binary {} bytes, mime={}]",
            raw.len(),
            mime.unwrap_or("unknown")
        );
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        serde_json::to_string_pretty(&v).unwrap_or_else(|_| trimmed.to_string())
    } else {
        trimmed.to_string()
    }
}

fn resource_to_text(res: &Value) -> String {
    let Some(obj) = res.as_object() else {
        return res.to_string();
    };
    let mime = obj
        .get("mimeType")
        .or_else(|| obj.get("mime_type"))
        .and_then(|v| v.as_str());
    if let Some(t) = obj.get("text").and_then(|v| v.as_str()) {
        if !t.trim().is_empty() {
            if let Ok(v) = serde_json::from_str::<Value>(t) {
                return serde_json::to_string_pretty(&v).unwrap_or_else(|_| t.to_string());
            }
            return t.to_string();
        }
    }
    if let Some(b) = obj.get("blob").and_then(|v| v.as_str()) {
        return blob_to_text(b, mime);
    }
    serde_json::to_string_pretty(res).unwrap_or_else(|_| res.to_string())
}

fn flatten_block(block: &Value) -> Vec<Value> {
    let Some(obj) = block.as_object() else {
        return vec![json!({ "type": "text", "text": block.to_string() })];
    };
    let btype = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
    match btype {
        "text" => {
            let t = obj.get("text").and_then(|v| v.as_str()).unwrap_or("");
            if t.is_empty() { vec![] } else { vec![block.clone()] }
        }
        "resource" | "embedded_resource" | "embedded-resource" => {
            let res = obj
                .get("resource")
                .or_else(|| obj.get("embeddedResource"))
                .unwrap_or(block);
            let txt = resource_to_text(res);
            vec![json!({ "type": "text", "text": if txt.is_empty() { block.to_string() } else { txt } })]
        }
        "resource_link" => {
            let uri = obj.get("uri").and_then(|v| v.as_str()).unwrap_or("");
            let name = obj.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let label = if !name.is_empty() && name != uri {
                format!("{name} {uri}")
            } else {
                uri.to_string()
            };
            vec![json!({ "type": "text", "text": label.trim() })]
        }
        _ => {
            if obj.contains_key("blob") || obj.contains_key("resource") {
                let res = obj.get("resource").unwrap_or(block);
                vec![json!({ "type": "text", "text": resource_to_text(res) })]
            } else {
                vec![block.clone()]
            }
        }
    }
}

fn compact_description(s: &str, max_chars: usize) -> String {
    let single = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if single.chars().count() <= max_chars {
        return single;
    }
    let cut: String = single.chars().take(max_chars).collect();
    if let Some(pos) = cut.rfind(". ") {
        if cut[..pos].chars().count() >= max_chars / 2 {
            return format!("{}.", &cut[..pos]);
        }
    }
    format!("{}...", cut.trim_end_matches([' ', ',', ';', ':']))
}

fn compact_schema(val: &mut Value, depth: usize) {
    if let Some(obj) = val.as_object_mut() {
        if let Some(desc) = obj
            .get("description")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
        {
            let limit = if depth <= 1 { 180 } else { 90 };
            obj.insert("description".into(), json!(compact_description(&desc, limit)));
        }
        for (k, v) in obj.iter_mut() {
            if k != "enum" && k != "required" {
                compact_schema(v, depth + 1);
            }
        }
    } else if let Some(arr) = val.as_array_mut() {
        for item in arr.iter_mut() {
            compact_schema(item, depth + 1);
        }
    }
}

fn transform_result(mut msg: Value) -> Value {
    let Some(result) = msg.get_mut("result").and_then(|v| v.as_object_mut()) else {
        return msg;
    };

    // Flatten embedded resource/blob content blocks & structuredContent to text
    let has_content = result.contains_key("content");
    let has_sc = result.contains_key("structuredContent");
    if has_content || has_sc {
        let mut new_content = Vec::new();
        if let Some(content) = result.get("content").and_then(|v| v.as_array()) {
            for b in content {
                new_content.extend(flatten_block(b));
            }
        }
        if let Some(sc) = result.get("structuredContent") {
            let sc_text = if let Some(s) = sc.as_str() {
                s.to_string()
            } else {
                serde_json::to_string_pretty(sc).unwrap_or_default()
            };
            let dup = new_content
                .iter()
                .any(|b| b.get("text").and_then(|v| v.as_str()) == Some(sc_text.as_str()));
            if !sc_text.is_empty() && !dup {
                new_content.push(json!({ "type": "text", "text": sc_text }));
            }
        }
        if new_content.is_empty() && result.get("isError").and_then(|v| v.as_bool()) == Some(true) {
            new_content.push(json!({ "type": "text", "text": serde_json::to_string(result).unwrap_or_default() }));
        }
        if !new_content.is_empty() {
            result.insert("content".into(), Value::Array(new_content));
        }
    }

    // Filter tools/list to ALLOW_TOOLS + compact verbose schema descriptions
    if let Some(tools) = result.get("tools").and_then(|v| v.as_array()).cloned() {
        let mut kept = Vec::new();
        for mut t in tools {
            let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if ALLOW_TOOLS.contains(&name) {
                if let Some(desc) = t
                    .get("description")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                {
                    t["description"] = json!(compact_description(&desc, 220));
                }
                if let Some(schema) = t.get_mut("inputSchema") {
                    compact_schema(schema, 0);
                }
                kept.push(t);
            }
        }
        if !kept.iter().any(|t| t.get("name").and_then(|v| v.as_str()) == Some("canvas_qa")) {
            kept.push(cdp::tool_def());
        }
        result.insert("tools".into(), Value::Array(kept));
        result.remove("nextCursor");
    }

    msg
}

// ---------------------------------------------------------------------------
// Daemon: persistent SSH + powerbi-modeling-mcp.exe with Unix socket auth,
// lock-free full-duplex I/O, generation-guarded EOF, and watch-based readiness
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadyState {
    Starting,
    Ready,
    Failed,
}

struct ExeState {
    child: Option<Child>,
    generation: u64,
    pending: HashMap<String, oneshot::Sender<Value>>,
    init_cache: Option<Value>,
    tools_cache: Option<Value>,
    prompts_cache: Option<Value>,
    next_internal_id: u64,
    dead: bool,
}

#[derive(Clone)]
struct ExeManager {
    /// Serializes spawn + readiness wait + re-initialize so concurrent clients never
    /// race to kill each other's SSH child or send calls before ready.
    start_lock: Arc<Mutex<()>>,
    /// Dedicated stdin lock — never holds `state` across `stdin.write().await`,
    /// eliminating full-duplex pipe deadlocks.
    stdin: Arc<Mutex<Option<ChildStdin>>>,
    state: Arc<Mutex<ExeState>>,
    qa: cdp::QaBridge,
}

impl ExeManager {
    fn new() -> Self {
        Self {
            start_lock: Arc::new(Mutex::new(())),
            stdin: Arc::new(Mutex::new(None)),
            state: Arc::new(Mutex::new(ExeState {
                child: None,
                generation: 0,
                pending: HashMap::new(),
                init_cache: None,
                tools_cache: None,
                prompts_cache: None,
                next_internal_id: 1,
                dead: true,
            })),
            qa: cdp::QaBridge::new(),
        }
    }

    async fn shutdown(&self) {
        self.qa.shutdown().await;
        let old = {
            let mut g = self.state.lock().await;
            g.dead = true;
            g.pending.clear();
            g.child.take()
        };
        *self.stdin.lock().await = None;
        if let Some(mut c) = old {
            let _ = c.kill().await;
        }
    }

    async fn ensure_started(&self) -> Result<()> {
        let _start_guard = self.start_lock.lock().await;

        let need_spawn = {
            let mut g = self.state.lock().await;
            let exited = g
                .child
                .as_mut()
                .map(|c| c.try_wait().ok().flatten().is_some())
                .unwrap_or(true);
            g.dead || exited
        };
        if !need_spawn {
            return Ok(());
        }

        let host = ssh_host();
        eprintln!("pbi-vm-mcp-daemon: spawning persistent ssh to {host}");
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
                r"C:\Tools\powerbi-modeling-mcp\powerbi-modeling-mcp.exe --start --skip-confirmation",
            ])
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("failed to spawn ssh pbi-vm")?;

        let stdin = child.stdin.take().ok_or_else(|| anyhow!("missing child stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| anyhow!("missing child stdout"))?;
        let stderr = child.stderr.take().ok_or_else(|| anyhow!("missing child stderr"))?;

        let (ready_tx, mut ready_rx) = watch::channel(ReadyState::Starting);
        let ready_tx_err = ready_tx.clone();
        let ready_tx_out = ready_tx;

        let (my_gen, old_child, has_init_cache) = {
            let mut g = self.state.lock().await;
            g.generation += 1;
            let cur_gen = g.generation;
            let old = g.child.replace(child);
            g.dead = false;
            (cur_gen, old, g.init_cache.is_some())
        };
        // Swap stdin & terminate any previous child OUTSIDE `self.state` lock
        *self.stdin.lock().await = Some(stdin);
        if let Some(mut old) = old_child {
            let _ = old.kill().await;
        }

        // Stderr reader: signals Ready on "Application started" (uses raw bytes so non-UTF8 never fails)
        tokio::spawn(async move {
            let mut br = BufReader::new(stderr);
            let mut buf = Vec::new();
            while let Ok(n) = br.read_until(b'\n', &mut buf).await {
                if n == 0 {
                    break;
                }
                let line = String::from_utf8_lossy(&buf);
                eprint!("pbi-vm-exe-stderr: {line}");
                if line.contains("Application started") {
                    let _ = ready_tx_err.send(ReadyState::Ready);
                }
                buf.clear();
            }
        });

        // Stdout reader: dispatches JSON-RPC responses and guards EOF cleanup with `my_gen`
        let state_out = Arc::clone(&self.state);
        let stdin_out = Arc::clone(&self.stdin);
        tokio::spawn(async move {
            let mut br = BufReader::new(stdout);
            loop {
                match read_mcp_message(&mut br).await {
                    Ok(Some(msg)) => {
                        if let Some(id_val) = msg.get("id") {
                            let key = id_val.to_string();
                            let tx = state_out.lock().await.pending.remove(&key);
                            if let Some(tx) = tx {
                                let _ = tx.send(msg);
                            }
                        }
                    }
                    Ok(None) | Err(_) => {
                        eprintln!("pbi-vm-mcp-daemon: exe stdout EOF (gen={my_gen})");
                        let clear_stdin = {
                            let mut g = state_out.lock().await;
                            if g.generation == my_gen {
                                g.dead = true;
                                g.pending.clear();
                                true
                            } else {
                                false
                            }
                        };
                        if clear_stdin {
                            *stdin_out.lock().await = None;
                        }
                        if *ready_tx_out.borrow() == ReadyState::Starting {
                            let _ = ready_tx_out.send(ReadyState::Failed);
                        }
                        break;
                    }
                }
            }
        });

        // Wait for watch channel to transition from Starting -> Ready or Failed
        let wait_res = tokio::time::timeout(Duration::from_secs(45), async {
            while *ready_rx.borrow() == ReadyState::Starting {
                if ready_rx.changed().await.is_err() {
                    break;
                }
            }
            *ready_rx.borrow()
        })
        .await;

        match wait_res {
            Ok(ReadyState::Ready) => {
                eprintln!("pbi-vm-mcp-daemon: exe ready (gen={my_gen})");
            }
            Ok(ReadyState::Failed) => {
                self.state.lock().await.dead = true;
                bail!("pbi-vm SSH/exe exited before becoming ready (is pbi-vm reachable?)");
            }
            _ => {
                if self.state.lock().await.dead {
                    bail!("pbi-vm SSH/exe died during startup");
                }
                bail!("Timed out waiting 45s for powerbi-modeling-mcp.exe on pbi-vm");
            }
        }

        if has_init_cache {
            let resp = self
                .call_raw(
                    json!({
                        "jsonrpc": "2.0",
                        "id": "daemon-reinit",
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": { "name": "pbi-vm-mcp-daemon", "version": "0.1" }
                        }
                    }),
                    Duration::from_secs(30),
                )
                .await?;
            if resp.get("error").is_some() {
                bail!("pbi-vm re-initialize failed: {resp}");
            }
            self.send_notification(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
                .await?;
        }

        Ok(())
    }

    async fn send_notification(&self, msg: Value) -> Result<()> {
        let mut sin = self.stdin.lock().await;
        if let Some(stdin) = sin.as_mut() {
            write_ndjson(stdin, &msg).await?;
        }
        Ok(())
    }

    async fn call_raw(&self, mut msg: Value, timeout: Duration) -> Result<Value> {
        let Some(orig_id) = msg.get("id").cloned() else {
            self.send_notification(msg).await?;
            return Ok(Value::Null);
        };

        let (internal_id_str, rx) = {
            let mut g = self.state.lock().await;
            g.next_internal_id += 1;
            let iid = json!(format!("pbi-{}", g.next_internal_id));
            let key = iid.to_string();
            let (tx, rx) = oneshot::channel();
            g.pending.insert(key.clone(), tx);
            msg["id"] = iid;
            (key, rx)
        };

        // Write to stdin WITHOUT holding `self.state`
        let write_res = {
            let mut sin = self.stdin.lock().await;
            match sin.as_mut() {
                Some(stdin) => write_ndjson(stdin, &msg).await,
                None => Err(anyhow!("exe stdin unavailable")),
            }
        };
        if let Err(e) = write_res {
            let mut g = self.state.lock().await;
            g.pending.remove(&internal_id_str);
            g.dead = true;
            return Err(e);
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(mut resp)) => {
                resp["id"] = orig_id;
                Ok(resp)
            }
            Ok(Err(_)) => Ok(json!({
                "jsonrpc": "2.0",
                "id": orig_id,
                "error": { "code": -32000, "message": "pbi-vm-mcp-daemon: exe connection closed mid-request" }
            })),
            Err(_) => {
                self.state.lock().await.pending.remove(&internal_id_str);
                let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("?");
                let tool = msg.pointer("/params/name").and_then(|v| v.as_str()).unwrap_or("");
                let op = msg
                    .pointer("/params/arguments/request/operation")
                    .or_else(|| msg.pointer("/params/arguments/operation"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let hint = if tool.contains("connection") || op.to_ascii_lowercase().contains("connect") {
                    " (Connect ops may block on interactive Entra sign-in on pbi-vm; check Desktop on the VM)"
                } else {
                    ""
                };
                Ok(json!({
                    "jsonrpc": "2.0",
                    "id": orig_id,
                    "error": {
                        "code": -32000,
                        "message": format!("pbi-vm-mcp-daemon: timeout after {}s ({method}/{tool}/{op}){hint}", timeout.as_secs())
                    }
                }))
            }
        }
    }

    async fn handle(&self, msg: Value) -> Result<Option<Value>> {
        let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let id = msg.get("id").cloned();

        // Enforce ALLOW_TOOLS server-side on every tools/call
        if method == "tools/call" {
            let name = msg
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !ALLOW_TOOLS.contains(&name) {
                return Ok(id.map(|i| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": i,
                        "error": {
                            "code": -32601,
                            "message": format!("pbi-vm-mcp: tool {name:?} is not in ALLOW_TOOLS")
                        }
                    })
                }));
            }
            if name == "canvas_qa" {
                let args = msg
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let (text, is_err) = match self.qa.execute(&args).await {
                    Ok(v) => (serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string()), false),
                    Err(e) => (format!("{e:#}"), true),
                };
                return Ok(id.map(|i| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": i,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": is_err
                        }
                    })
                }));
            }
        }

        if method == "initialize" {
            if let Some(mut cached) = self.state.lock().await.init_cache.clone() {
                if let Some(i) = id {
                    cached["id"] = i;
                }
                return Ok(Some(cached));
            }
            self.ensure_started().await?;
            let resp = self.call_raw(msg, Duration::from_secs(FAST_TIMEOUT_SECS)).await?;
            if resp.get("result").is_some() {
                self.state.lock().await.init_cache = Some(resp.clone());
            }
            return Ok(Some(resp));
        }

        if method == "notifications/initialized" {
            let cached = {
                let g = self.state.lock().await;
                g.init_cache.is_some() && g.tools_cache.is_some()
            };
            if cached {
                return Ok(None);
            }
            self.ensure_started().await?;
            self.send_notification(msg).await?;
            return Ok(None);
        }

        if method == "tools/list" {
            if let Some(mut cached) = self.state.lock().await.tools_cache.clone() {
                if let Some(i) = id {
                    cached["id"] = i;
                }
                return Ok(Some(cached));
            }
            self.ensure_started().await?;
            let resp = self.call_raw(msg, Duration::from_secs(FAST_TIMEOUT_SECS)).await?;
            if resp.get("result").is_some() {
                self.state.lock().await.tools_cache = Some(resp.clone());
            }
            return Ok(Some(resp));
        }

        if method == "prompts/list" {
            if let Some(mut cached) = self.state.lock().await.prompts_cache.clone() {
                if let Some(i) = id {
                    cached["id"] = i;
                }
                return Ok(Some(cached));
            }
            self.ensure_started().await?;
            let resp = self.call_raw(msg, Duration::from_secs(FAST_TIMEOUT_SECS)).await?;
            if resp.get("result").is_some() {
                self.state.lock().await.prompts_cache = Some(resp.clone());
            }
            return Ok(Some(resp));
        }

        if method == "resources/list" {
            return Ok(id.map(|i| json!({ "jsonrpc": "2.0", "id": i, "result": { "resources": [] } })));
        }

        if method == "ping" {
            return Ok(id.map(|i| json!({ "jsonrpc": "2.0", "id": i, "result": {} })));
        }

        if id.is_none() {
            self.ensure_started().await?;
            self.send_notification(msg).await?;
            return Ok(None);
        }

        self.ensure_started().await?;
        let timeout = timeout_for(&msg);
        let resp = self.call_raw(msg, timeout).await?;
        Ok(Some(resp))
    }
}

async fn run_daemon() -> Result<()> {
    let sock_path = socket_path()?;
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    // Remove stale socket only if no live daemon is listening on it
    if sock_path.exists() {
        if UnixStream::connect(&sock_path).await.is_ok() {
            eprintln!("pbi-vm-mcp-daemon: already running at {}", sock_path.display());
            return Ok(());
        }
        let _ = std::fs::remove_file(&sock_path);
    }

    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("bind Unix socket {}", sock_path.display()))?;
    let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
    eprintln!("pbi-vm-mcp-daemon: listening on {}", sock_path.display());

    let mgr = ExeManager::new();
    let warm = mgr.clone();
    tokio::spawn(async move {
        if let Err(e) = warm.ensure_started().await {
            eprintln!("pbi-vm-mcp-daemon: initial warmup failed (will retry on demand): {e:#}");
        }
    });

    // Clean shutdown on SIGINT / SIGTERM
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;

    loop {
        tokio::select! {
            _ = sigterm.recv() => {
                eprintln!("pbi-vm-mcp-daemon: SIGTERM received, shutting down");
                mgr.shutdown().await;
                let _ = std::fs::remove_file(&sock_path);
                return Ok(());
            }
            _ = sigint.recv() => {
                eprintln!("pbi-vm-mcp-daemon: SIGINT received, shutting down");
                mgr.shutdown().await;
                let _ = std::fs::remove_file(&sock_path);
                return Ok(());
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let m = mgr.clone();
                tokio::spawn(async move {
                    let (rh, mut wh) = stream.into_split();
                    let mut br = BufReader::new(rh);
                    while let Ok(Some(msg)) = read_mcp_message(&mut br).await {
                        let req_id = msg.get("id").cloned();
                        match m.handle(msg).await {
                            Ok(Some(reply)) => {
                                if write_ndjson(&mut wh, &reply).await.is_err() {
                                    break;
                                }
                            }
                            Ok(None) => {}
                            Err(e) => {
                                eprintln!("pbi-vm-mcp-daemon: handle err: {e:#}");
                                if let Some(id) = req_id {
                                    let err_resp = json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": { "code": -32000, "message": format!("pbi-vm-mcp-daemon: {e:#}") }
                                    });
                                    if write_ndjson(&mut wh, &err_resp).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Client (stdio MCP): connects to 0600 Unix socket, auto-spawns daemon
// ---------------------------------------------------------------------------

async fn connect_or_spawn_daemon() -> Result<UnixStream> {
    let sock_path = socket_path()?;
    if let Ok(s) = UnixStream::connect(&sock_path).await {
        return Ok(s);
    }

    let exe = std::env::current_exe()?;
    let log_dir = home_dir()?.join(".cache/pbi-vm-mcp");
    std::fs::create_dir_all(&log_dir)?;
    let _ = std::fs::set_permissions(&log_dir, std::fs::Permissions::from_mode(0o700));
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(log_dir.join("pbi-vm-mcp-daemon.log"))?;
    let log_err = log_file.try_clone()?;

    let mut cmd = std::process::Command::new(exe);
    cmd.arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));
    unsafe {
        cmd.pre_exec(|| {
            libc_setsid();
            Ok(())
        });
    }
    let _child = cmd.spawn().context("spawn pbi-vm-mcp daemon")?;

    for _ in 0..100 {
        if let Ok(s) = UnixStream::connect(&sock_path).await {
            return Ok(s);
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    bail!("pbi-vm-mcp daemon failed to listen at {}", sock_path.display());
}

#[inline]
fn libc_setsid() {
    unsafe extern "C" {
        fn setsid() -> i32;
    }
    unsafe {
        setsid();
    }
}

async fn run_stdio_client() -> Result<()> {
    let stream = connect_or_spawn_daemon().await?;
    let (rh, mut wh) = stream.into_split();
    let mut daemon_reader = BufReader::new(rh);

    let mut stdin_reader = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();

    while let Some(msg) = read_mcp_message(&mut stdin_reader).await? {
        let req_id = msg.get("id").cloned();
        write_ndjson(&mut wh, &msg).await?;
        let Some(expected_id) = req_id else {
            continue;
        };
        let Some(reply) = read_mcp_message(&mut daemon_reader).await? else {
            let err = json!({
                "jsonrpc": "2.0",
                "id": expected_id,
                "error": { "code": -32000, "message": "pbi-vm-mcp: daemon connection closed" }
            });
            let _ = write_ndjson(&mut stdout, &err).await;
            break;
        };
        let transformed = transform_result(reply);
        write_ndjson(&mut stdout, &transformed).await?;
    }

    Ok(())
}

async fn run_qa_cli(args: &[String]) -> Result<()> {
    let Some(op) = args.first().map(|s| s.as_str()) else {
        bail!("Usage: pbi-vm-mcp qa <pages|status|wait-pages|goto|sweep|scan-errors|digest|cards|visuals|matrix|slicers|set-slicer|fire-bookmark|cross-filter|hover|click|deselect|screenshot> [target] [--out file.png] [--timeout 60] [--ctrl]");
    };
    let mut target: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut ctrl = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                if i + 1 >= args.len() {
                    bail!("--out requires a filename");
                }
                out_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--timeout" => {
                if i + 1 >= args.len() {
                    bail!("--timeout requires seconds");
                }
                timeout_secs = Some(args[i + 1].parse().context("invalid --timeout")?);
                i += 2;
            }
            "--ctrl" => {
                ctrl = true;
                i += 1;
            }
            other if other.starts_with("--") => bail!("Unknown flag: {other}"),
            other => {
                if op == "screenshot" && out_path.is_none() {
                    out_path = Some(other.to_string());
                } else if target.is_none() {
                    target = Some(other.to_string());
                }
                i += 1;
            }
        }
    }

    let mut params = json!({ "operation": op, "ctrl": ctrl });
    if let Some(t) = target {
        params["target"] = json!(t);
    }
    if let Some(o) = out_path {
        params["output_path"] = json!(o);
    }
    if let Some(ts) = timeout_secs {
        params["timeout_secs"] = json!(ts);
    }

    let stream = connect_or_spawn_daemon().await?;
    let (rh, mut wh) = stream.into_split();
    let mut br = BufReader::new(rh);
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "canvas_qa", "arguments": params }
    });
    write_ndjson(&mut wh, &req).await?;
    let reply = tokio::time::timeout(Duration::from_secs(330), read_mcp_message(&mut br))
        .await
        .map_err(|_| anyhow!("Timed out waiting for pbi-vm-mcp daemon response"))??
        .ok_or_else(|| anyhow!("daemon closed connection"))?;
    if let Some(err) = reply.get("error") {
        bail!("{err}");
    }
    let text = reply
        .pointer("/result/content/0/text")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    println!("{text}");
    if reply.pointer("/result/isError").and_then(|v| v.as_bool()) == Some(true) {
        std::process::exit(1);
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("stdio");
    match cmd {
        "daemon" => run_daemon().await,
        "stdio" | "mcp" | "--stdio" => run_stdio_client().await,
        "qa" => run_qa_cli(&args[2..]).await,
        other => {
            eprintln!("Usage: pbi-vm-mcp [stdio | daemon | qa <op> [target]]");
            bail!("Unknown subcommand: {other}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_for_detects_xmla_refresh() {
        let msg = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "table_operations",
                "arguments": { "request": { "operation": "RefreshWithXMLA" } }
            }
        });
        assert_eq!(timeout_for(&msg), Duration::from_secs(LONG_TIMEOUT_SECS));

        let fast = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "table_operations",
                "arguments": { "request": { "operation": "List" } }
            }
        });
        assert_eq!(timeout_for(&fast), Duration::from_secs(FAST_TIMEOUT_SECS));
    }

    #[test]
    fn compact_description_utf8_safe() {
        let s = "Hello — world. More details follow here that exceed the limit.";
        let out = compact_description(s, 20);
        assert!(out.starts_with("Hello"));
    }
}
