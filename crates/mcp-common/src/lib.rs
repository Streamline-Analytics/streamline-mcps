#[cfg(feature = "guard")]
pub mod guard;
pub mod keychain;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::future::Future;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

/// Maximum JSON-RPC message body size (16 MiB) to prevent Content-Length / line OOM DoS.
pub const MAX_MSG_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

impl ToolDef {
    pub fn new(name: impl Into<String>, description: impl Into<String>, input_schema: Value) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            input_schema,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ToolResult {
    pub text: String,
    pub is_error: bool,
}

impl ToolResult {
    pub fn text(s: impl Into<String>) -> Self {
        Self {
            text: s.into(),
            is_error: false,
        }
    }

    pub fn json<T: Serialize>(val: &T) -> Self {
        match serde_json::to_string_pretty(val) {
            Ok(s) => Self::text(s),
            Err(e) => Self::error(format!("JSON serialization error: {e}")),
        }
    }

    pub fn error(s: impl Into<String>) -> Self {
        Self {
            text: s.into(),
            is_error: true,
        }
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// Strictly require `"jsonrpc": "2.0"` so arbitrary JSON log lines containing
/// `"id"` or `"error"` are never misinterpreted as RPC frames.
pub fn looks_like_rpc(v: &Value) -> bool {
    v.as_object().is_some_and(|m| {
        m.get("jsonrpc").and_then(|x| x.as_str()) == Some("2.0")
            && (m.contains_key("method") || m.contains_key("result") || m.contains_key("error"))
    })
}

/// Read up to `max_bytes` until `\n` (or EOF) as raw bytes so non-UTF-8 log output
/// from child processes never aborts the reader.
async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize> {
    buf.clear();
    let mut total = 0usize;
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_bytes {
                reader.consume(take);
                bail!("Line exceeded max limit of {max_bytes} bytes");
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let len = avail.len();
        if total + len > max_bytes {
            bail!("Line exceeded max limit of {max_bytes} bytes");
        }
        buf.extend_from_slice(avail);
        reader.consume(len);
        total += len;
    }
}

/// Read one JSON-RPC 2.0 message from an async reader, supporting both NDJSON
/// and Content-Length framed messages with strict memory bounds and UTF-8 tolerance
/// for stray noise/log lines.
pub async fn read_mcp_message<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<Option<Value>> {
    let mut line_buf = Vec::with_capacity(4096);
    loop {
        let n = read_bounded_line(reader, &mut line_buf, MAX_MSG_BYTES).await?;
        if n == 0 {
            return Ok(None);
        }
        let line_lossy = String::from_utf8_lossy(&line_buf);
        let trimmed = line_lossy.trim().trim_start_matches('\u{FEFF}');
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.to_ascii_lowercase().starts_with("content-length:") {
            let len_str = trimmed.split_once(':').map(|x| x.1.trim()).unwrap_or("");
            let content_len: usize = len_str
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid Content-Length header: {len_str:?}"))?;
            if content_len > MAX_MSG_BYTES {
                bail!("Content-Length {content_len} exceeds limit {MAX_MSG_BYTES}");
            }
            // Consume remaining headers until blank line; abort cleanly on EOF
            let mut header_buf = Vec::new();
            loop {
                let h = read_bounded_line(reader, &mut header_buf, MAX_HEADER_LINE_BYTES).await?;
                if h == 0 {
                    return Ok(None);
                }
                if header_buf == b"\r\n" || header_buf == b"\n" {
                    break;
                }
            }
            if content_len == 0 {
                continue;
            }
            let mut body = vec![0u8; content_len];
            reader.read_exact(&mut body).await?;
            let body_slice = body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&body);
            if let Ok(v) = serde_json::from_slice::<Value>(body_slice)
                && looks_like_rpc(&v)
            {
                return Ok(Some(v));
            }
            continue;
        }
        if trimmed.starts_with('{') {
            let slice = line_buf.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&line_buf);
            if let Ok(v) = serde_json::from_slice::<Value>(slice)
                && looks_like_rpc(&v)
            {
                return Ok(Some(v));
            }
        }
        // Ignore stray non-JSON / non-RPC log lines
    }
}

pub async fn write_ndjson<W: AsyncWriteExt + Unpin>(writer: &mut W, msg: &Value) -> Result<()> {
    let mut s = serde_json::to_string(msg)?;
    s.push('\n');
    writer.write_all(s.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn run_stdio_server<F, Fut>(
    server_name: &str,
    server_version: &str,
    tools: Vec<ToolDef>,
    handler: F,
) -> Result<()>
where
    F: Fn(String, Value) -> Fut,
    Fut: Future<Output = ToolResult>,
{
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin);
    let mut stdout = tokio::io::stdout();

    while let Some(raw) = read_mcp_message(&mut reader).await? {
        let req: JsonRpcRequest = match serde_json::from_value(raw) {
            Ok(r) => r,
            Err(_) => continue,
        };

        let Some(id) = req.id else {
            continue;
        };

        let resp = match req.method.as_str() {
            "initialize" => {
                let proto = req
                    .params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2024-11-05");
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": proto,
                        "capabilities": { "tools": {} },
                        "serverInfo": {
                            "name": server_name,
                            "version": server_version
                        }
                    }
                })
            }
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tools }
            }),
            "resources/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "resources": [] }
            }),
            "prompts/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "prompts": [] }
            }),
            "tools/call" => {
                let name = req
                    .params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                let res = handler(name, args).await;
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": res.text }],
                        "isError": res.is_error
                    }
                })
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {other}")
                }
            }),
        };

        write_ndjson(&mut stdout, &resp).await?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ignores_non_utf8_and_non_rpc_lines() {
        let mut data = Vec::new();
        data.extend_from_slice(b"info: stray \xff\xfe log line\n");
        data.extend_from_slice(b"{\"id\":1,\"error\":\"not-jsonrpc\"}\n");
        data.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
        let mut r = BufReader::new(&data[..]);
        let msg = read_mcp_message(&mut r).await.unwrap().unwrap();
        assert_eq!(msg["id"], 7);
        assert_eq!(msg["method"], "ping");
    }

    #[tokio::test]
    async fn rejects_oversized_content_length() {
        let data = b"Content-Length: 999999999\r\n\r\n{}";
        let mut r = BufReader::new(&data[..]);
        assert!(read_mcp_message(&mut r).await.is_err());
    }
}
