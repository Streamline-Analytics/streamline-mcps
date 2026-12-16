use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use mcp_common::{ToolDef, ToolResult, run_stdio_server};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, client_async};

const DEFAULT_CDP_PORT: u16 = 9222;
const MAX_SCREENSHOT_B64: usize = 14 * 1024 * 1024; // ~10.5 MiB raw PNG cap
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
static SHOT_SEQ: AtomicU64 = AtomicU64::new(1);

fn eval_allowed_in_mcp() -> bool {
    std::env::var("PBI_QA_ALLOW_EVAL")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn screenshot_base_dir() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("PBI_QA_OUTPUT_DIR") {
        if !custom.trim().is_empty() {
            let p = PathBuf::from(custom);
            std::fs::create_dir_all(&p)?;
            return Ok(p.canonicalize()?);
        }
    }
    #[cfg(windows)]
    let base = std::env::var("LOCALAPPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| PathBuf::from(s).join("Temp").join("pbi-qa"))
        .unwrap_or_else(|| std::env::temp_dir().join("pbi-qa"));

    #[cfg(not(windows))]
    let base = std::env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| PathBuf::from(s).join(".cache/pbi-qa"))
        .unwrap_or_else(|| std::env::temp_dir().join("pbi-qa"));

    std::fs::create_dir_all(&base)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700));
    }
    Ok(base.canonicalize()?)
}

/// Confine screenshot output to `base_dir`, require `.png` extension, reject `..`/symlinks,
/// and write atomically via `create_new` (never overwrites existing files or follows symlinks).
fn safe_write_png(requested: Option<&str>, b64: &str) -> Result<(PathBuf, usize)> {
    if b64.len() > MAX_SCREENSHOT_B64 {
        bail!("Screenshot exceeds maximum allowed size (~10.5 MiB)");
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64)?;
    if bytes.len() < 8 || &bytes[..8] != PNG_MAGIC {
        bail!("Captured screenshot payload is not a valid PNG");
    }

    let base = screenshot_base_dir()?;
    let target_name = if let Some(req) = requested.filter(|s| !s.trim().is_empty()) {
        let p = Path::new(req.trim());
        // Accept either a simple filename (placed inside base) or an absolute path already inside base
        let rel = if p.is_absolute() {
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
                bail!("Screenshot output_path must be inside {}", base.display());
            }
            canon_parent.join(fname)
        } else {
            for comp in p.components() {
                match comp {
                    Component::Normal(_) => {}
                    _ => bail!("Screenshot output_path cannot contain traversal components: {req:?}"),
                }
            }
            base.join(p)
        };
        if !rel
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("png"))
        {
            bail!("Screenshot output_path must end with .png");
        }
        rel
    } else {
        let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let seq = SHOT_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        base.join(format!("pbi-qa-{ts}-{pid}-{seq}.png"))
    };

    if let Some(parent) = target_name.parent() {
        if parent != base {
            std::fs::create_dir_all(parent)?;
            let canon_p = parent.canonicalize()?;
            if !canon_p.starts_with(&base) {
                bail!("Screenshot output directory escapes {}", base.display());
            }
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&target_name)
        .with_context(|| format!("Failed to create new PNG at {} (refusing to overwrite existing file/symlink)", target_name.display()))?;
    f.write_all(&bytes)?;
    f.flush()?;
    Ok((target_name, bytes.len()))
}

fn validate_cdp_ws_path(raw_ws: &str, expected_port: u16) -> Result<String> {
    let parsed = url::Url::parse(raw_ws).with_context(|| format!("Invalid webSocketDebuggerUrl: {raw_ws:?}"))?;
    if parsed.scheme() != "ws" {
        bail!("CDP webSocketDebuggerUrl must use ws://");
    }
    let host = parsed.host_str().unwrap_or("");
    if host != "127.0.0.1" && host != "localhost" {
        bail!("Refusing non-loopback CDP host: {host:?}");
    }
    if parsed.port().unwrap_or(0) != expected_port {
        bail!("CDP WebSocket port mismatch");
    }
    let path = parsed.path();
    let Some(id) = path.strip_prefix("/devtools/page/") else {
        bail!("Unexpected CDP WebSocket path: {path:?}");
    };
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        bail!("Invalid CDP target id in path: {path:?}");
    }
    Ok(path.to_string())
}

struct CdpSession {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
    title: String,
}

impl CdpSession {
    async fn connect_report_view(port: u16) -> Result<Self> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?;

        let resp = http
            .get(format!("http://127.0.0.1:{port}/json"))
            .header("Host", format!("127.0.0.1:{port}"))
            .send()
            .await
            .with_context(|| {
                format!(
                    "Cannot reach Power BI Desktop CDP at 127.0.0.1:{port}. Is Power BI Desktop open with WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port={port}?"
                )
            })?;

        if !resp.status().is_success() {
            bail!("CDP /json returned HTTP {}", resp.status());
        }

        let targets: Vec<Value> = resp.json().await.context("Invalid CDP /json payload")?;
        let target = targets
            .iter()
            .find(|t| {
                t.get("type").and_then(|v| v.as_str()) == Some("page")
                    && t.get("url")
                        .and_then(|v| v.as_str())
                        .is_some_and(|u| u.contains("reportView"))
            })
            .ok_or_else(|| {
                anyhow!("No Power BI Desktop reportView target found in CDP /json (is a .pbix/.pbip open?)")
            })?;

        let raw_ws = target
            .get("webSocketDebuggerUrl")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("CDP target missing webSocketDebuggerUrl"))?;
        let title = target
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let path = validate_cdp_ws_path(raw_ws, port)?;

        let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(("127.0.0.1", port)))
            .await
            .map_err(|_| anyhow!("Timed out connecting TCP to 127.0.0.1:{port}"))?
            .context("Failed to connect to CDP port")?;

        let ws_uri = format!("ws://127.0.0.1:{port}{path}");
        let mut req = ws_uri.into_client_request()?;
        req.headers_mut()
            .insert("Host", HeaderValue::from_str(&format!("127.0.0.1:{port}"))?);

        let (ws, _) = tokio::time::timeout(
            Duration::from_secs(10),
            client_async(req, MaybeTlsStream::Plain(tcp)),
        )
        .await
        .map_err(|_| anyhow!("CDP WebSocket handshake timed out"))?
        .context("CDP WebSocket handshake failed")?;

        Ok(Self { ws, next_id: 1, title })
    }

    async fn send(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({ "id": id, "method": method, "params": params });
        let deadline = Instant::now() + Duration::from_secs(30);

        tokio::time::timeout(
            Duration::from_secs(10),
            self.ws.send(Message::Text(payload.to_string().into())),
        )
        .await
        .map_err(|_| anyhow!("CDP send timed out for {method}"))?
        .with_context(|| format!("CDP send failed for {method}"))?;

        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                bail!("CDP call {method} timed out after 30s");
            }
            let frame = tokio::time::timeout(rem, self.ws.next())
                .await
                .map_err(|_| anyhow!("CDP call {method} timed out"))?;
            let Some(msg) = frame else {
                bail!("CDP WebSocket closed while waiting for {method}");
            };
            match msg? {
                Message::Text(txt) => {
                    let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                        continue;
                    };
                    if v.get("id").and_then(|x| x.as_u64()) == Some(id) {
                        if let Some(err) = v.get("error") {
                            bail!("CDP error on {method}: {err}");
                        }
                        return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                    }
                }
                Message::Ping(p) => {
                    let rem_p = deadline.saturating_duration_since(Instant::now());
                    let _ = tokio::time::timeout(rem_p, self.ws.send(Message::Pong(p))).await;
                }
                Message::Close(_) => bail!("CDP WebSocket received Close frame during {method}"),
                _ => {}
            }
        }
    }

    async fn eval(&mut self, expr: &str) -> Result<Value> {
        let res = self
            .send(
                "Runtime.evaluate",
                json!({
                    "expression": expr,
                    "returnByValue": true,
                    "awaitPromise": true
                }),
            )
            .await?;
        if let Some(exc) = res.get("exceptionDetails") {
            let msg = exc
                .pointer("/exception/description")
                .or_else(|| exc.get("text"))
                .and_then(|v| v.as_str())
                .unwrap_or("JS evaluation exception");
            bail!("Canvas JS error: {msg}");
        }
        Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }

    async fn mouse_click(&mut self, x: f64, y: f64, ctrl: bool) -> Result<()> {
        let modifiers = if ctrl { 2 } else { 0 };
        self.send(
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseMoved", "x": x, "y": y, "modifiers": modifiers }),
        )
        .await?;
        self.send(
            "Input.dispatchMouseEvent",
            json!({ "type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1, "modifiers": modifiers }),
        )
        .await?;
        self.send(
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1, "modifiers": modifiers }),
        )
        .await?;
        Ok(())
    }

    async fn mouse_move(&mut self, x: f64, y: f64) -> Result<()> {
        self.send("Input.dispatchMouseEvent", json!({ "type": "mouseMoved", "x": x, "y": y }))
            .await?;
        Ok(())
    }

    async fn select_all_and_type(&mut self, text: &str) -> Result<()> {
        // Ctrl+A then Backspace so existing search text is cleared before typing
        self.send(
            "Input.dispatchKeyEvent",
            json!({ "type": "keyDown", "key": "a", "code": "KeyA", "modifiers": 2, "windowsVirtualKeyCode": 65 }),
        )
        .await?;
        self.send(
            "Input.dispatchKeyEvent",
            json!({ "type": "keyUp", "key": "a", "code": "KeyA", "modifiers": 2, "windowsVirtualKeyCode": 65 }),
        )
        .await?;
        self.send(
            "Input.dispatchKeyEvent",
            json!({ "type": "keyDown", "key": "Backspace", "code": "Backspace", "windowsVirtualKeyCode": 8 }),
        )
        .await?;
        self.send(
            "Input.dispatchKeyEvent",
            json!({ "type": "keyUp", "key": "Backspace", "code": "Backspace", "windowsVirtualKeyCode": 8 }),
        )
        .await?;
        self.send("Input.insertText", json!({ "text": text })).await?;
        self.send(
            "Input.dispatchKeyEvent",
            json!({ "type": "keyDown", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13 }),
        )
        .await?;
        self.send(
            "Input.dispatchKeyEvent",
            json!({ "type": "keyUp", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13 }),
        )
        .await?;
        Ok(())
    }

    async fn press_escape(&mut self) -> Result<()> {
        self.send(
            "Input.dispatchKeyEvent",
            json!({ "type": "keyDown", "key": "Escape", "code": "Escape", "windowsVirtualKeyCode": 27 }),
        )
        .await?;
        self.send(
            "Input.dispatchKeyEvent",
            json!({ "type": "keyUp", "key": "Escape", "code": "Escape", "windowsVirtualKeyCode": 27 }),
        )
        .await?;
        Ok(())
    }

    async fn close(mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), self.ws.close(None)).await;
    }
}

// ---------------------------------------------------------------------------
// Power BI Desktop 2.15x WebView2 DOM helpers
// ---------------------------------------------------------------------------

// Extract tab label safely without stripping trailing 'x' from real names like "Matrix" or "Tax".
const JS_TAB_NAME_FN: &str = r#"const tabName = (e) => {
  const lbl = e.querySelector('pbi-text-label, .textLabel, .itemName, .sectionTitle, [data-testid="page-tab-title"]');
  if (lbl) return (lbl.textContent || '').trim();
  const clone = e.cloneNode(true);
  clone.querySelectorAll('[data-testid="section-delete-icon"],.sectionDeleteIcon,[aria-hidden="true"],button,[role="button"],.deleteButton,.closeButton').forEach(b => b.remove());
  return (clone.textContent || '').trim();
};"#;

fn js_list_pages() -> String {
    format!(
        r#"(() => {{ {JS_TAB_NAME_FN} return [...document.querySelectorAll('.carouselScrollPane [role="tab"]')]
  .map(e => ({{ name: tabName(e), active: e.getAttribute('aria-selected') === 'true' }}))
  .filter(t => t.name); }})()"#
    )
}

fn js_active_page() -> String {
    format!(
        r#"(() => {{ {JS_TAB_NAME_FN} const a = [...document.querySelectorAll('.carouselScrollPane [role="tab"]')]
  .find(e => e.getAttribute('aria-selected') === 'true'); return a ? tabName(a) : ''; }})()"#
    )
}

const JS_CARDS: &str = r#"(() => {
  const out = new Set();
  document.querySelectorAll('.visualContainer').forEach(el => {
    const t = (el.innerText || '').trim().replace(/\s+/g, ' ');
    if (t) out.add(t.slice(0, 240));
  });
  return [...out];
})()"#;

const JS_VISUALS: &str = r#"(() => [...document.querySelectorAll('.visualContainer')].map(e => {
  const r = e.getBoundingClientRect();
  return { aria: (e.getAttribute('aria-label') || '').slice(0, 80), x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) };
}).filter(v => v.w > 3 && v.h > 3))()"#;

// Require explicit error DOM elements OR full Power BI visual error messages (avoid false positives on "Error Code" columns).
const JS_SCAN_ERRORS: &str = r#"(() => {
  const bad = [];
  document.querySelectorAll('.visualContainer').forEach(el => {
    const err = el.querySelector('.errorContainer,.visualError,.cardError,.warningIcon,[class*="error" i]:not([class*="errorbar" i])');
    const txt = el.textContent || '';
    if (err || /can.?t display this visual|couldn.?t (load|retrieve) the data|something went wrong|visual has exceeded the available resources|out of memory|Resource Governing/i.test(txt)) {
      bad.push(((el.getAttribute('aria-label') || '').slice(0, 80)) || '(unlabelled)');
    }
  });
  return bad;
})()"#;

const JS_UNTITLED: &str = r#"(() => { const t = document.body?.innerText || ''; return t.includes('Untitled - Power BI Desktop') || t.includes('Import data from SQL Server') || t.includes('Paste data into a blank table'); })()"#;

const JS_SLICERS: &str = r#"(() => [...document.querySelectorAll('.visualContainer')]
  .filter(e => /slicer/i.test(e.className) || e.querySelector('.slicer, [class*="slicer" i]'))
  .map(e => {
    const sel = [...e.querySelectorAll('.slicerItemContainer[aria-checked="true"],[role="option"][aria-selected="true"],[aria-pressed="true"]')]
      .map(x => (x.getAttribute('aria-label') || x.textContent || '').trim());
    const shown = (e.innerText || '').replace(/\s+/g, ' ').slice(0, 80);
    return { title: (e.getAttribute('aria-label') || '').slice(0, 60), shown, selected: sel };
  }))()"#;

fn js_goto(name: &str) -> String {
    let q = serde_json::to_string(name).unwrap_or_else(|_| "\"\"".into());
    format!(
        r#"((n) => {{
          {JS_TAB_NAME_FN}
          const t = [...document.querySelectorAll('.carouselScrollPane [role="tab"]')]
            .find(e => tabName(e) === n);
          if (!t) return false;
          t.scrollIntoView({{ block: 'nearest', inline: 'center' }});
          t.click();
          return true;
        }})({q})"#
    )
}

fn js_read_matrix(hint: Option<&str>) -> String {
    let q = serde_json::to_string(&hint.unwrap_or("")).unwrap_or_else(|_| "\"\"".into());
    format!(
        r#"((hint) => {{
          const NOISE = /^(Scroll (up|down|left|right)|Additional Conditional Formatting)$/;
          const buildGrid = (v) => {{
            const cells = [];
            for (const e of v.querySelectorAll('*')) {{
              if (e.children.length !== 0 || e.closest('svg')) continue;
              const txt = (e.textContent || '').trim();
              if (!txt || NOISE.test(txt)) continue;
              const r = e.getBoundingClientRect();
              if (r.width <= 0 || r.height <= 0) continue;
              cells.push({{ t: txt, x: Math.round(r.x), y: Math.round(r.y) }});
            }}
            cells.sort((a, b) => a.y - b.y || a.x - b.x);
            const rows = []; let cur = null, lastY = -9999;
            for (const c of cells) {{
              if (Math.abs(c.y - lastY) > 8) {{ cur = []; rows.push(cur); lastY = c.y; }}
              cur.push(c);
            }}
            const grid = rows.map(r => {{
              const seen = new Set();
              return r.sort((a, b) => a.x - b.x).filter(c => {{
                const k = c.x + ':' + c.t;
                if (seen.has(k)) return false;
                seen.add(k); return true;
              }}).map(c => c.t);
            }});
            const cols = grid.reduce((m, r) => Math.max(m, r.length), 0);
            return {{ grid, cols }};
          }};
          let pool = [...document.querySelectorAll('.visualContainer')].filter(v => v.getBoundingClientRect().width > 40);
          if (hint) pool = pool.filter(v => (v.getAttribute('aria-label') || '').toLowerCase().includes(hint.toLowerCase()));
          const tables = pool.filter(v => v.querySelector('[role="grid"],[role="treegrid"],.tableEx,.pivotTable'));
          const candidates = tables.length ? tables : pool;
          const scored = candidates.map(v => ({{ v, ...buildGrid(v) }})).filter(o => o.grid.length > 1)
            .sort((a, b) => (b.cols - a.cols) || (b.grid.length - a.grid.length));
          const pick = scored[0];
          if (!pick || pick.cols < 2) return {{ found: false, note: 'No multi-column table/matrix found (fire bookmark first or pass hint)' }};
          return {{ found: true, title: (pick.v.getAttribute('aria-label') || '').slice(0, 80), columns: pick.cols, rowCount: pick.grid.length, rows: pick.grid }};
        }})({q})"#
    )
}

fn js_find_text_center(text: &str, exact: bool, slicer_only: bool) -> String {
    let q = serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into());
    let scope = if slicer_only {
        r#"[...document.querySelectorAll('.visualContainer')].filter(e => /slicer/i.test(e.className) || e.querySelector('.slicer, [class*="slicer" i]')).flatMap(c => [...c.querySelectorAll('.slicerItemContainer,[role="option"],[role="row"],[role="gridcell"],span,div')])"#
    } else {
        r#"[...document.querySelectorAll('[role="row"],[role="gridcell"],[role="button"],.slicerItemContainer,button,span,div,a')]"#
    };
    format!(
        r#"((t, exact) => {{
          const match = (s) => s && (exact ? s.trim() === t : s.includes(t));
          const pool = {scope};
          const el = pool.find(e => {{
            if (e.children.length > 2) return false;
            const r = e.getBoundingClientRect();
            if (r.width <= 0 || r.height <= 0) return false;
            return match(e.getAttribute('aria-label') || '') || match(e.textContent || '');
          }});
          if (!el) return null;
          el.scrollIntoView({{ block: 'nearest', inline: 'nearest' }});
          const r = el.getBoundingClientRect();
          return {{ x: r.x + r.width / 2, y: r.y + r.height / 2 }};
        }})({q}, {exact})"#
    )
}

async fn goto_page(cdp: &mut CdpSession, name: &str) -> Result<bool> {
    let ok = cdp.eval(&js_goto(name)).await?.as_bool().unwrap_or(false);
    if ok {
        tokio::time::sleep(Duration::from_millis(900)).await;
    }
    Ok(ok)
}

async fn click_by_text(
    cdp: &mut CdpSession,
    text: &str,
    exact: bool,
    ctrl: bool,
    slicer_only: bool,
) -> Result<bool> {
    let pt = cdp.eval(&js_find_text_center(text, exact, slicer_only)).await?;
    let (Some(x), Some(y)) = (
        pt.get("x").and_then(|v| v.as_f64()),
        pt.get("y").and_then(|v| v.as_f64()),
    ) else {
        return Ok(false);
    };
    cdp.mouse_click(x, y, ctrl).await?;
    tokio::time::sleep(Duration::from_millis(700)).await;
    Ok(true)
}

async fn execute_qa(args: &Value, port: u16, allow_eval: bool) -> Result<Value> {
    let op_raw = args
        .get("operation")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("operation is required"))?;
    let op = op_raw.replace('-', "_");
    let target = args.get("target").and_then(|v| v.as_str()).unwrap_or("");
    let ctrl = args.get("ctrl").and_then(|v| v.as_bool()).unwrap_or(false);

    if op == "eval" && !allow_eval {
        bail!("operation 'eval' is disabled in MCP mode (set PBI_QA_ALLOW_EVAL=1 to opt in, or run via CLI)");
    }
    if op == "close" {
        return close_desktop(port).await;
    }
    if op == "reopen" {
        let max_secs = args
            .get("timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(120)
            .clamp(15, 300);
        return reopen_desktop(target, port, max_secs).await;
    }

    let mut cdp = CdpSession::connect_report_view(port).await?;
    let target_title = cdp.title.clone();

    let result: Result<Value> = async {
        match op.as_str() {
            "pages" => cdp.eval(&js_list_pages()).await,
            "status" => {
                let active = cdp.eval(&js_active_page()).await?;
                let untitled = cdp.eval(JS_UNTITLED).await?.as_bool().unwrap_or(false);
                if untitled {
                    Ok(json!({
                        "active": active,
                        "targetTitle": target_title,
                        "blocked": "waiting_for_dialog",
                        "note": "Power BI Desktop is on the Untitled start screen — check the Desktop window and click OK on the 'Potential security risk' dialog if prompted."
                    }))
                } else {
                    Ok(json!({ "active": active, "targetTitle": target_title }))
                }
            }
            "wait_pages" => {
                let max_secs = args
                    .get("timeout_secs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(60)
                    .clamp(5, 300);
                let start = Instant::now();
                let mut untitled_streak = 0u32;
                loop {
                    let untitled = cdp.eval(JS_UNTITLED).await?.as_bool().unwrap_or(false);
                    if !untitled {
                        let pages = cdp.eval(&js_list_pages()).await?;
                        if let Some(arr) = pages.as_array() {
                            if !arr.is_empty() {
                                return Ok(json!({ "ready": true, "count": arr.len(), "pages": pages }));
                            }
                        }
                        untitled_streak = 0;
                    } else {
                        untitled_streak += 1;
                        if untitled_streak >= 3 && start.elapsed() >= Duration::from_secs(6) {
                            return Ok(json!({
                                "ready": false,
                                "count": 0,
                                "blocked": "waiting_for_dialog",
                                "note": "Power BI Desktop is still on the Untitled start screen — likely waiting for you to click OK on the 'Potential security risk' dialog."
                            }));
                        }
                    }
                    if start.elapsed() >= Duration::from_secs(max_secs) {
                        return Ok(json!({ "ready": false, "count": 0, "note": "Timed out waiting for pages" }));
                    }
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                }
            }
            "goto" => {
                if target.trim().is_empty() {
                    bail!("target (page name) is required for goto");
                }
                let switched = goto_page(&mut cdp, target).await?;
                let active = cdp.eval(&js_active_page()).await?;
                Ok(json!({ "switched": switched, "active": active }))
            }
            "scan_errors" => {
                let page = cdp.eval(&js_active_page()).await?;
                let broken = cdp.eval(JS_SCAN_ERRORS).await?;
                Ok(json!({ "page": page, "broken": broken }))
            }
            "cards" | "read" => {
                let all = cdp.eval(JS_CARDS).await?;
                if target.trim().is_empty() {
                    Ok(all)
                } else {
                    let needle = target.to_lowercase();
                    let filtered: Vec<Value> = all
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|v| v.as_str().is_some_and(|s| s.to_lowercase().contains(&needle)))
                        .collect();
                    Ok(Value::Array(filtered))
                }
            }
            "visuals" => cdp.eval(JS_VISUALS).await,
            "matrix" | "table" => {
                let hint = if target.trim().is_empty() { None } else { Some(target) };
                cdp.eval(&js_read_matrix(hint)).await
            }
            "slicers" | "read_slicers" => cdp.eval(JS_SLICERS).await,
            "digest" => {
                let page = cdp.eval(&js_active_page()).await?;
                let visuals = cdp.eval(JS_VISUALS).await?;
                let broken = cdp.eval(JS_SCAN_ERRORS).await?;
                let values = cdp.eval(JS_CARDS).await?;
                Ok(json!({
                    "page": page,
                    "visualCount": visuals.as_array().map(|a| a.len()).unwrap_or(0),
                    "broken": broken,
                    "values": values
                }))
            }
            "sweep" => {
                let pages = cdp.eval(&js_list_pages()).await?;
                let page_list = pages.as_array().cloned().unwrap_or_default();
                let start_page = page_list
                    .iter()
                    .find(|p| p.get("active").and_then(|v| v.as_bool()) == Some(true))
                    .and_then(|p| p.get("name").and_then(|v| v.as_str()))
                    .map(|s| s.to_string());

                let mut report = Vec::new();
                let mut total_broken = 0usize;
                let mut all_switched = true;
                for pg in &page_list {
                    let Some(name) = pg.get("name").and_then(|v| v.as_str()) else { continue };
                    let switched = goto_page(&mut cdp, name).await?;
                    if !switched {
                        all_switched = false;
                        report.push(json!({
                            "page": name,
                            "switched": false,
                            "visuals": 0,
                            "broken": ["Failed to switch to page tab"]
                        }));
                        total_broken += 1;
                        continue;
                    }
                    let broken = cdp.eval(JS_SCAN_ERRORS).await?;
                    let visuals = cdp.eval(JS_VISUALS).await?;
                    let bcount = broken.as_array().map(|a| a.len()).unwrap_or(0);
                    total_broken += bcount;
                    report.push(json!({
                        "page": name,
                        "switched": true,
                        "visuals": visuals.as_array().map(|a| a.len()).unwrap_or(0),
                        "broken": broken
                    }));
                }
                if let Some(orig) = start_page {
                    let _ = goto_page(&mut cdp, &orig).await;
                }
                Ok(json!({
                    "pageCount": report.len(),
                    "totalBroken": total_broken,
                    "pass": !report.is_empty() && all_switched && total_broken == 0,
                    "pages": report
                }))
            }
            "set_slicer" => {
                if target.trim().is_empty() {
                    bail!("target (slicer item text) is required for set_slicer");
                }
                if click_by_text(&mut cdp, target, true, ctrl, true).await? {
                    return Ok(json!({ "ok": true, "selected": target }));
                }
                // Try opening collapsed slicer dropdowns (scoped strictly inside slicer visualContainers)
                let dds = cdp
                    .eval(r#"(() => {
                      const out = [];
                      for (const vc of document.querySelectorAll('.visualContainer')) {
                        if (!/slicer/i.test(vc.className) && !vc.querySelector('.slicer,[class*="slicer" i]')) continue;
                        const d = vc.querySelector('[aria-expanded="false"],.slicer-dropdown-menu');
                        if (!d) continue;
                        const r = d.getBoundingClientRect();
                        if (r.width > 0 && r.height > 0) out.push({ x: r.x + r.width / 2, y: r.y + r.height / 2 });
                      }
                      return out;
                    })()"#)
                    .await?;
                if let Some(arr) = dds.as_array() {
                    for dd in arr {
                        if let (Some(x), Some(y)) = (dd.get("x").and_then(|v| v.as_f64()), dd.get("y").and_then(|v| v.as_f64())) {
                            cdp.mouse_click(x, y, false).await?;
                            tokio::time::sleep(Duration::from_millis(500)).await;
                            // Popup dropdown list renders in body overlay, so search all slicer/option items
                            if click_by_text(&mut cdp, target, true, ctrl, false).await? {
                                return Ok(json!({ "ok": true, "selected": target }));
                            }
                        }
                    }
                }
                // Try slicer search input (scoped to slicer containers)
                let inp = cdp
                    .eval(r#"(() => {
                      for (const vc of document.querySelectorAll('.visualContainer')) {
                        if (!/slicer/i.test(vc.className) && !vc.querySelector('.slicer,[class*="slicer" i]')) continue;
                        const i = vc.querySelector('.searchInput input, input[type="text"], input[aria-label*="Search" i]');
                        if (!i) continue;
                        const r = i.getBoundingClientRect();
                        if (r.width > 0 && r.height > 0) return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
                      }
                      return null;
                    })()"#)
                    .await?;
                if let (Some(x), Some(y)) = (inp.get("x").and_then(|v| v.as_f64()), inp.get("y").and_then(|v| v.as_f64())) {
                    cdp.mouse_click(x, y, false).await?;
                    cdp.select_all_and_type(target).await?;
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    let clicked = click_by_text(&mut cdp, target, false, ctrl, true).await?;
                    return Ok(json!({ "ok": true, "typed": target, "selected": clicked }));
                }
                Ok(json!({ "ok": false, "note": format!("No matching slicer item or search input for {target:?}") }))
            }
            "fire_bookmark" => {
                if target.trim().is_empty() {
                    bail!("target (bookmark/button name) is required for fire_bookmark");
                }
                let fired = click_by_text(&mut cdp, target, true, true, false).await?;
                if fired {
                    tokio::time::sleep(Duration::from_millis(900)).await;
                }
                Ok(json!({ "fired": fired, "target": target }))
            }
            "click" => {
                if target.trim().is_empty() {
                    bail!("target text is required for click");
                }
                let clicked = click_by_text(&mut cdp, target, false, ctrl, false).await?;
                Ok(json!({ "clicked": clicked, "target": target }))
            }
            "cross_filter" => {
                if target.trim().is_empty() {
                    bail!("target (data point aria-label substring) is required for cross_filter");
                }
                let fp_js = r#"(() => ({ cards: [...document.querySelectorAll('.visualContainer')].map(e => (e.innerText || '').replace(/\s+/g, ' ')).join('|'), hi: document.querySelectorAll('.highlight,[class*="highlight"]').length }))()"#;
                let before = cdp.eval(fp_js).await?;
                let q = serde_json::to_string(target)?;
                let pt = cdp
                    .eval(&format!(
                        r#"((lab) => {{
                          const pool = [...document.querySelectorAll('svg [aria-label]'), ...document.querySelectorAll('[aria-label]')];
                          const el = pool.find(e => {{
                            if (!(e.getAttribute('aria-label') || '').includes(lab)) return false;
                            if (!/column|bar|point|slice|arc|dot|series|rect|path|circle/i.test((e.getAttribute('class') || '') + ' ' + e.tagName)) return false;
                            const r = e.getBoundingClientRect();
                            return r.width > 0 && r.height > 0;
                          }});
                          if (!el) return null;
                          el.scrollIntoView({{ block: 'nearest', inline: 'nearest' }});
                          const r = el.getBoundingClientRect();
                          return {{ x: r.x + r.width / 2, y: r.y + r.height / 2 }};
                        }})({q})"#
                    ))
                    .await?;
                let (Some(x), Some(y)) = (pt.get("x").and_then(|v| v.as_f64()), pt.get("y").and_then(|v| v.as_f64())) else {
                    return Ok(json!({ "fired": false, "note": format!("No visible data element matched {target:?}") }));
                };
                cdp.mouse_click(x, y, false).await?;
                tokio::time::sleep(Duration::from_millis(800)).await;
                let after = cdp.eval(fp_js).await?;
                let hi_before = before["hi"].as_u64().unwrap_or(0);
                let hi_after = after["hi"].as_u64().unwrap_or(0);
                let val_changed = before["cards"] != after["cards"];
                Ok(json!({
                    "fired": hi_after != hi_before || val_changed,
                    "highlightsBefore": hi_before,
                    "highlightsAfter": hi_after,
                    "valueChanged": val_changed
                }))
            }
            "hover" => {
                if target.trim().is_empty() {
                    bail!("target (aria-label substring) is required for hover");
                }
                let q = serde_json::to_string(target)?;
                let pt = cdp
                    .eval(&format!(
                        r#"((lab) => {{
                          const pool = [...document.querySelectorAll('svg [aria-label]'), ...document.querySelectorAll('[aria-label]')];
                          const el = pool.find(e => {{
                            if (!(e.getAttribute('aria-label') || '').includes(lab)) return false;
                            const r = e.getBoundingClientRect();
                            return r.width > 0 && r.height > 0;
                          }});
                          if (!el) return null;
                          el.scrollIntoView({{ block: 'nearest', inline: 'nearest' }});
                          const r = el.getBoundingClientRect();
                          return {{ x: r.x + r.width / 2, y: r.y + r.height / 2 }};
                        }})({q})"#
                    ))
                    .await?;
                let (Some(x), Some(y)) = (pt.get("x").and_then(|v| v.as_f64()), pt.get("y").and_then(|v| v.as_f64())) else {
                    return Ok(json!({ "ok": false, "note": format!("No visible element matched {target:?}") }));
                };
                cdp.mouse_move(x, y).await?;
                tokio::time::sleep(Duration::from_millis(600)).await;
                let tip = cdp
                    .eval(r#"(() => {
                      const tips = [...document.querySelectorAll('.tooltip-container,[class*="tooltip" i]')];
                      const vis = tips.find(t => { const r = t.getBoundingClientRect(); return r.width > 0 && r.height > 0 && (t.innerText || '').trim(); });
                      return vis ? (vis.innerText || '').replace(/\s+/g, ' ').trim() : '';
                    })()"#)
                    .await?;
                let tip_s = tip.as_str().unwrap_or("");
                Ok(json!({ "ok": !tip_s.is_empty(), "tooltip": tip_s }))
            }
            "deselect" => {
                let pages = cdp.eval(&js_list_pages()).await?;
                let list = pages.as_array().cloned().unwrap_or_default();
                let cur = list.iter().find(|p| p["active"] == true).and_then(|p| p["name"].as_str());
                let other = list.iter().find(|p| p["name"].as_str() != cur).and_then(|p| p["name"].as_str());
                if let (Some(c), Some(o)) = (cur, other) {
                    let s1 = goto_page(&mut cdp, o).await?;
                    let s2 = goto_page(&mut cdp, c).await?;
                    Ok(json!({ "ok": s1 && s2, "method": "page-bounce" }))
                } else {
                    cdp.press_escape().await?;
                    Ok(json!({ "ok": true, "method": "escape" }))
                }
            }
            "screenshot" => {
                let res = cdp
                    .send("Page.captureScreenshot", json!({ "format": "png" }))
                    .await?;
                let b64 = res
                    .get("data")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("Page.captureScreenshot missing data"))?;
                if b64.len() > MAX_SCREENSHOT_B64 {
                    bail!("Captured PNG exceeds 10.5 MiB transport cap");
                }
                let active = cdp.eval(&js_active_page()).await.unwrap_or(Value::Null);
                let return_b64 = args
                    .get("return_base64")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if return_b64 {
                    return Ok(json!({ "page": active, "png_base64": b64 }));
                }
                let req_out = args.get("output_path").and_then(|v| v.as_str());
                let (saved, bytes) = safe_write_png(req_out, b64)?;
                Ok(json!({
                    "saved": saved.display().to_string(),
                    "bytes": bytes,
                    "page": active
                }))
            }
            "eval" => {
                if target.trim().is_empty() {
                    bail!("target (JS expression) is required for eval");
                }
                let val = cdp.eval(target).await?;
                Ok(json!({ "result": val }))
            }
            other => bail!("Unknown canvas_qa operation: {other}"),
        }
    }
    .await;

    cdp.close().await;
    result
}

#[cfg(windows)]
async fn close_desktop(port: u16) -> Result<Value> {
    let closed = std::process::Command::new("taskkill.exe")
        .args(["/F", "/IM", "PBIDesktop.exe", "/T"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(1))
        .build()?;
    for _ in 0..20 {
        if http
            .get(format!("http://127.0.0.1:{port}/json/version"))
            .send()
            .await
            .is_err()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(json!({ "closed": closed }))
}

#[cfg(not(windows))]
async fn close_desktop(_port: u16) -> Result<Value> {
    bail!("`pbi-qa close` is Windows-only")
}

#[cfg(windows)]
async fn reopen_desktop(pbip: &str, port: u16, timeout_secs: u64) -> Result<Value> {
    let pbip_trimmed = pbip.trim();
    if pbip_trimmed.is_empty() {
        bail!("target (.pbip/.pbix path) is required for reopen");
    }
    if !pbip_trimmed.to_ascii_lowercase().ends_with(".pbip")
        && !pbip_trimmed.to_ascii_lowercase().ends_with(".pbix")
    {
        bail!("target must end with .pbip or .pbix");
    }
    let close_res = close_desktop(port).await?;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let launch_res = launch_desktop(pbip_trimmed, port).await?;
    let wait_res = Box::pin(execute_qa(
        &json!({ "operation": "wait_pages", "timeout_secs": timeout_secs }),
        port,
        false,
    ))
    .await?;
    Ok(json!({
        "reopened": true,
        "closedPrevious": close_res["closed"],
        "launch": launch_res,
        "wait": wait_res
    }))
}

#[cfg(not(windows))]
async fn reopen_desktop(_pbip: &str, _port: u16, _timeout_secs: u64) -> Result<Value> {
    bail!("`pbi-qa reopen` is Windows-only")
}

#[cfg(windows)]
async fn launch_desktop(pbip: &str, port: u16) -> Result<Value> {
    let pbip_raw = PathBuf::from(pbip);
    if !pbip_raw.exists() {
        bail!("File not found: {pbip}");
    }
    // Canonicalize and strip \\?\ verbatim prefix (MSIX Power BI Desktop rejects verbatim paths)
    let canon = pbip_raw.canonicalize()?;
    let canon_str = canon.to_string_lossy();
    let pbip_clean = canon_str.strip_prefix(r"\\?\").unwrap_or(&canon_str).to_string();

    let mut candidates = Vec::new();
    for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(base) = std::env::var(env_key) {
            candidates.push(PathBuf::from(base).join(r"Microsoft Power BI Desktop\bin\PBIDesktop.exe"));
        }
    }
    let msi_exe = candidates.into_iter().find(|p| p.is_file());
    let (exe, is_store) = if let Some(p) = msi_exe {
        (p, false)
    } else if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let store_alias = PathBuf::from(local_app).join(r"Microsoft\WindowsApps\PBIDesktopStore.exe");
        if store_alias.exists() {
            (store_alias, true)
        } else {
            bail!("PBIDesktop.exe not found (checked %ProgramFiles% and %LOCALAPPDATA%\\Microsoft\\WindowsApps)");
        }
    } else {
        bail!("PBIDesktop.exe not found");
    };

    let existing_args = std::env::var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS").unwrap_or_default();
    let cdp_flag = format!("--remote-debugging-port={port}");
    if is_store && !existing_args.contains(&cdp_flag) {
        bail!(
            "Microsoft Store Power BI Desktop (PBIDesktopStore.exe) ignores per-process env vars. Set Machine/User env var WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS={cdp_flag} once, restart Desktop, and retry."
        );
    }
    let merged_args = if existing_args.contains(&cdp_flag) {
        existing_args
    } else if existing_args.trim().is_empty() {
        cdp_flag
    } else {
        format!("{existing_args} {cdp_flag}")
    };

    let mut child = std::process::Command::new(&exe)
        .arg(&pbip_clean)
        .env("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", merged_args)
        .spawn()
        .with_context(|| format!("Failed to launch {}", exe.display()))?;

    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()?;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if !is_store {
            if let Ok(Some(status)) = child.try_wait() {
                bail!("Power BI Desktop exited prematurely with status {status}");
            }
        }
        if let Ok(resp) = http
            .get(format!("http://127.0.0.1:{port}/json/version"))
            .header("Host", format!("127.0.0.1:{port}"))
            .send()
            .await
        {
            if resp.status().is_success() {
                let ver: Value = resp.json().await.unwrap_or_default();
                return Ok(json!({
                    "launched": true,
                    "exe": exe.display().to_string(),
                    "pbip": pbip_clean,
                    "port": port,
                    "browser": ver.get("Browser")
                }));
            }
        }
    }
    bail!("Launched Power BI Desktop, but CDP port {port} did not appear within 80s.");
}

#[cfg(not(windows))]
async fn launch_desktop(_pbip: &str, _port: u16) -> Result<Value> {
    bail!("`pbi-qa launch` is Windows-only (launches local Power BI Desktop)")
}

fn build_mcp_tools() -> Vec<ToolDef> {
    let mut ops = vec![
        "pages", "status", "wait_pages", "goto", "sweep", "scan_errors", "digest",
        "cards", "visuals", "matrix", "slicers", "set_slicer",
        "fire_bookmark", "cross_filter", "hover", "click", "deselect",
        "screenshot", "close", "reopen",
    ];
    if eval_allowed_in_mcp() {
        ops.push("eval");
    }
    vec![ToolDef::new(
        "canvas_qa",
        "QA a live Power BI Desktop report canvas directly over WebView2 CDP (zero Node/Playwright). Screenshots save safely inside the user-private pbi-qa temp directory.",
        json!({
            "type": "object",
            "properties": {
                "operation": { "type": "string", "enum": ops },
                "target": { "type": "string", "description": "Page name (goto), text/label (set_slicer/fire_bookmark/cross_filter/hover/click), filter substring (cards), or title hint (matrix)" },
                "ctrl": { "type": "boolean" },
                "output_path": { "type": "string", "description": "Optional .png filename (stored inside private pbi-qa temp dir)" },
                "return_base64": { "type": "boolean", "description": "Return png_base64 in JSON instead of writing to disk" },
                "timeout_secs": { "type": "integer", "description": "Max wait seconds for wait_pages (default 60)" }
            },
            "required": ["operation"]
        }),
    )]
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut port: u16 = std::env::var("PBI_CDP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_CDP_PORT);

    let mut clean: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--port" {
            if i + 1 >= args.len() {
                bail!("--port requires a port number (1-65535)");
            }
            let p: u16 = args[i + 1].parse().context("invalid --port")?;
            if p == 0 {
                bail!("--port must be 1-65535");
            }
            port = p;
            i += 2;
        } else {
            clean.push(args[i].clone());
            i += 1;
        }
    }

    let Some(cmd) = clean.first().map(|s| s.as_str()) else {
        eprintln!("pbi-qa — pure-Rust Power BI Desktop canvas QA (CDP WebSocket, zero Node/Playwright)");
        eprintln!("Usage:");
        eprintln!("  pbi-qa mcp [--port 9222]");
        eprintln!("  pbi-qa launch <Report.pbip> [--port 9222]");
        eprintln!("  pbi-qa <operation> [target] [--out file.png] [--timeout 60] [--base64] [--ctrl] [--port 9222]");
        return Ok(());
    };

    match cmd {
        "mcp" | "--stdio" => {
            let allow_eval = eval_allowed_in_mcp();
            run_stdio_server(
                "streamline-pbi-qa",
                env!("CARGO_PKG_VERSION"),
                build_mcp_tools(),
                move |name, a| async move {
                    if name != "canvas_qa" {
                        return ToolResult::error(format!("Unknown tool: {name}"));
                    }
                    match execute_qa(&a, port, allow_eval).await {
                        Ok(v) => ToolResult::json(&v),
                        Err(e) => ToolResult::error(format!("{e:#}")),
                    }
                },
            )
            .await
        }
        "launch" => {
            let pbip = clean
                .get(1)
                .ok_or_else(|| anyhow!("Usage: pbi-qa launch <path-to-pbip>"))?;
            let out = launch_desktop(pbip, port).await?;
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        op => {
            let mut target: Option<String> = None;
            let mut out_path: Option<String> = None;
            let mut timeout_secs: Option<u64> = None;
            let mut return_base64 = false;
            let mut ctrl = false;
            let mut j = 1;
            while j < clean.len() {
                match clean[j].as_str() {
                    "--out" => {
                        if j + 1 >= clean.len() {
                            bail!("--out requires a filename");
                        }
                        out_path = Some(clean[j + 1].clone());
                        j += 2;
                    }
                    "--timeout" => {
                        if j + 1 >= clean.len() {
                            bail!("--timeout requires seconds");
                        }
                        timeout_secs = Some(clean[j + 1].parse().context("invalid --timeout")?);
                        j += 2;
                    }
                    "--base64" => {
                        return_base64 = true;
                        j += 1;
                    }
                    "--ctrl" => {
                        ctrl = true;
                        j += 1;
                    }
                    other if other.starts_with("--") => bail!("Unknown flag: {other}"),
                    other => {
                        if op == "screenshot" && out_path.is_none() {
                            out_path = Some(other.to_string());
                        } else if target.is_none() {
                            target = Some(other.to_string());
                        }
                        j += 1;
                    }
                }
            }
            let mut payload = json!({
                "operation": op,
                "ctrl": ctrl,
                "return_base64": return_base64
            });
            if let Some(t) = target {
                payload["target"] = json!(t);
            }
            if let Some(o) = out_path {
                payload["output_path"] = json!(o);
            }
            if let Some(ts) = timeout_secs {
                payload["timeout_secs"] = json!(ts);
            }
            // CLI invoked directly by user allows `eval`
            let out = execute_qa(&payload, port, true).await?;
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_cdp_ws_url_strictly() {
        assert_eq!(
            validate_cdp_ws_path("ws://127.0.0.1:9222/devtools/page/ABC_123-def", 9222).unwrap(),
            "/devtools/page/ABC_123-def"
        );
        assert!(validate_cdp_ws_path("ws://evil.com:9222/devtools/page/ABC", 9222).is_err());
        assert!(validate_cdp_ws_path("ws://127.0.0.1:9999/devtools/page/ABC", 9222).is_err());
        assert!(validate_cdp_ws_path("ws://127.0.0.1:9222/devtools/page/../../x", 9222).is_err());
    }

    #[test]
    fn safe_write_png_blocks_traversal_and_bad_magic() {
        let valid_png_b64 = base64::engine::general_purpose::STANDARD.encode(PNG_MAGIC);
        assert!(safe_write_png(Some("../evil.png"), &valid_png_b64).is_err());
        assert!(safe_write_png(Some("/etc/passwd"), &valid_png_b64).is_err());
        assert!(safe_write_png(Some("bad.txt"), &valid_png_b64).is_err());
        let bad_b64 = base64::engine::general_purpose::STANDARD.encode(b"not a png");
        assert!(safe_write_png(Some("ok.png"), &bad_b64).is_err());
    }
}
