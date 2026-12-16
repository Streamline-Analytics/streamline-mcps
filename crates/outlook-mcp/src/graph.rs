use anyhow::{Context, Result, anyhow, bail};
use reqwest::Method;
use serde_json::{Value, json};

use crate::auth::{OAuthConfig, TokenManager};

const GRAPH_BASE: &str = "https://graph.microsoft.com/v1.0";

#[derive(Clone)]
pub struct GraphClient {
    http: reqwest::Client,
    tokens: TokenManager,
}

fn validate_segment<'a>(s: &'a str, label: &str) -> Result<&'a str> {
    let t = s.trim();
    if t.is_empty()
        || t == "."
        || t == ".."
        || t.contains('/')
        || t.contains('\\')
        || t.contains("..")
        || t.contains('?')
        || t.contains('#')
        || t.chars().any(|c| c.is_control())
    {
        bail!("Invalid {label}: {s:?}");
    }
    Ok(t)
}

fn build_graph_url(segments: &[&str]) -> Result<url::Url> {
    let mut u = url::Url::parse(GRAPH_BASE)?;
    {
        let mut ps = u
            .path_segments_mut()
            .map_err(|_| anyhow!("Invalid Graph base URL"))?;
        for seg in segments {
            ps.push(seg);
        }
    }
    Ok(u)
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Inject an HTML snippet right after `<body...>` when wrapping an HTML document,
/// or safely convert plain text into HTML before prepending.
fn merge_reply_html(reply_html: &str, existing: &str, existing_is_html: bool) -> String {
    if !existing_is_html {
        let safe_orig = escape_html(existing)
            .replace("\r\n", "<br>")
            .replace('\n', "<br>");
        return format!("{reply_html}<div>{safe_orig}</div>");
    }
    let lower = existing.to_ascii_lowercase();
    if let Some(body_idx) = lower.find("<body") {
        if let Some(close_rel) = lower[body_idx..].find('>') {
            let insert_at = body_idx + close_rel + 1;
            let mut out = String::with_capacity(existing.len() + reply_html.len());
            out.push_str(&existing[..insert_at]);
            out.push_str(reply_html);
            out.push_str(&existing[insert_at..]);
            return out;
        }
    }
    format!("{reply_html}{existing}")
}

/// Strip HTML tags, comments (incl. MSO conditionals), `<style>`/`<script>` blocks,
/// and decode HTML entities cleanly in a single non-double-decoding pass.
pub fn strip_html(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let chars: Vec<char> = html.chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut skip_block = false;

    while i < n {
        // HTML comment `<!-- ... -->`
        if i + 3 < n && chars[i] == '<' && chars[i + 1] == '!' && chars[i + 2] == '-' && chars[i + 3] == '-' {
            i += 4;
            while i + 2 < n && !(chars[i] == '-' && chars[i + 1] == '-' && chars[i + 2] == '>') {
                i += 1;
            }
            i = (i + 3).min(n);
            continue;
        }

        if chars[i] == '<' {
            i += 1;
            let mut tag_buf = String::new();
            let mut quote: Option<char> = None;
            while i < n {
                let c = chars[i];
                if let Some(q) = quote {
                    if c == q {
                        quote = None;
                    }
                    tag_buf.push(c);
                    i += 1;
                } else if c == '"' || c == '\'' {
                    quote = Some(c);
                    tag_buf.push(c);
                    i += 1;
                } else if c == '>' {
                    i += 1;
                    break;
                } else {
                    tag_buf.push(c);
                    i += 1;
                }
            }
            let t = tag_buf.trim().to_ascii_lowercase();
            let self_closing = t.ends_with('/');
            let name = t
                .trim_end_matches('/')
                .split_whitespace()
                .next()
                .unwrap_or("");
            if (name == "style" || name == "script") && !self_closing {
                skip_block = true;
            } else if name == "/style" || name == "/script" {
                skip_block = false;
            } else if matches!(name, "br" | "/p" | "/div" | "/li" | "/tr" | "/h1" | "/h2" | "/h3" | "/h4") {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            continue;
        }

        if !skip_block {
            out.push(chars[i]);
        }
        i += 1;
    }

    // Decode entities without double-decoding (`&amp;lt;` -> `&lt;`, NOT `<`)
    let mut decoded = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(amp) = rest.find('&') {
        decoded.push_str(&rest[..amp]);
        rest = &rest[amp..];
        if let Some(r) = rest.strip_prefix("&nbsp;") {
            decoded.push(' ');
            rest = r;
        } else if let Some(r) = rest.strip_prefix("&lt;") {
            decoded.push('<');
            rest = r;
        } else if let Some(r) = rest.strip_prefix("&gt;") {
            decoded.push('>');
            rest = r;
        } else if let Some(r) = rest.strip_prefix("&quot;") {
            decoded.push('"');
            rest = r;
        } else if let Some(r) = rest.strip_prefix("&#39;") {
            decoded.push('\'');
            rest = r;
        } else if let Some(r) = rest.strip_prefix("&#x27;") {
            decoded.push('\'');
            rest = r;
        } else if let Some(r) = rest.strip_prefix("&amp;") {
            decoded.push('&');
            rest = r;
        } else {
            decoded.push('&');
            rest = &rest[1..];
        }
    }
    decoded.push_str(rest);

    decoded
        .lines()
        .map(|l| l.trim_end())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_recipients(arr: Option<&Vec<Value>>) -> Vec<String> {
    let Some(list) = arr else { return Vec::new() };
    list.iter()
        .filter_map(|r| {
            let ea = r.get("emailAddress")?;
            let addr = ea.get("address").and_then(|v| v.as_str()).unwrap_or("");
            let name = ea.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if !name.is_empty() && name != addr {
                Some(format!("{name} <{addr}>"))
            } else if !addr.is_empty() {
                Some(addr.to_string())
            } else {
                None
            }
        })
        .collect()
}

fn to_graph_recipients(val: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some(arr) = val.as_array() {
        for item in arr {
            if let Some(s) = item.as_str() {
                if !s.trim().is_empty() {
                    out.push(json!({ "emailAddress": { "address": s.trim() } }));
                }
            }
        }
    } else if let Some(s) = val.as_str() {
        for part in s.split([',', ';']) {
            if !part.trim().is_empty() {
                out.push(json!({ "emailAddress": { "address": part.trim() } }));
            }
        }
    }
    out
}

fn quote_kql_search(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        let inner = &t[1..t.len() - 1];
        if !inner.contains('"') {
            return t.to_string();
        }
    }
    let escaped = t.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

impl GraphClient {
    pub fn new(cfg: OAuthConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent("streamline-outlook-mcp/0.1")
            .timeout(std::time::Duration::from_secs(45))
            .build()?;
        let tokens = TokenManager::new(cfg, http.clone());
        Ok(Self { http, tokens })
    }

    async fn send_once(
        &self,
        tok: &str,
        method: &Method,
        url: &str,
        body: Option<&Value>,
        extra_headers: &[(&str, &str)],
    ) -> Result<reqwest::Response> {
        let mut req = self
            .http
            .request(method.clone(), url)
            .bearer_auth(tok)
            .header("Accept", "application/json");
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        if let Some(b) = body {
            req = req.header("Content-Type", "application/json").json(b);
        }
        req.send().await.with_context(|| format!("{method} {url} failed"))
    }

    async fn call(
        &self,
        method: Method,
        url: &str,
        body: Option<Value>,
        extra_headers: &[(&str, &str)],
    ) -> Result<Value> {
        let tok = self.tokens.access_token().await?;
        let mut resp = self
            .send_once(&tok, &method, url, body.as_ref(), extra_headers)
            .await?;

        // Transparent 1-time retry after forced refresh on HTTP 401
        if resp.status().as_u16() == 401 {
            let fresh = self.tokens.force_refresh().await?;
            resp = self
                .send_once(&fresh, &method, url, body.as_ref(), extra_headers)
                .await?;
        }

        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let snippet: String = text.chars().take(1500).collect();
            bail!("Graph HTTP {} on {method} {url}: {snippet}", status.as_u16());
        }
        if text.trim().is_empty() {
            return Ok(json!({ "ok": true }));
        }
        Ok(serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text })))
    }

    pub async fn me(&self) -> Result<Value> {
        self.call(
            Method::GET,
            &format!("{GRAPH_BASE}/me?$select=displayName,mail,userPrincipalName"),
            None,
            &[],
        )
        .await
    }

    pub async fn list_mail_messages(&self, args: &Value) -> Result<Value> {
        let folder = args.get("folder").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty());
        let top = args.get("top").and_then(|v| v.as_u64()).unwrap_or(15).clamp(1, 50);
        let search = args.get("search").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty());
        let filter = args.get("filter").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty());

        if search.is_some() && filter.is_some() {
            bail!("Microsoft Graph does not allow combining `search` and `filter` on messages; put filter terms inside KQL `search` (e.g. 'isread:false from:alice').");
        }

        let mut u = if let Some(f) = folder {
            let seg = validate_segment(f, "folder")?;
            build_graph_url(&["me", "mailFolders", seg, "messages"])?
        } else {
            build_graph_url(&["me", "messages"])?
        };

        {
            let mut q = u.query_pairs_mut();
            q.append_pair("$top", &top.to_string());
            q.append_pair(
                "$select",
                "id,subject,from,toRecipients,ccRecipients,receivedDateTime,isRead,hasAttachments,bodyPreview,conversationId,isDraft",
            );
            if let Some(s) = search {
                q.append_pair("$search", &quote_kql_search(s));
            } else {
                let order = args
                    .get("orderby")
                    .and_then(|v| v.as_str())
                    .unwrap_or("receivedDateTime desc");
                q.append_pair("$orderby", order);
            }
            if let Some(flt) = filter {
                q.append_pair("$filter", flt);
            }
        }

        let extra: Vec<(&str, &str)> = if search.is_some() {
            vec![("ConsistencyLevel", "eventual")]
        } else {
            vec![]
        };

        let raw = self.call(Method::GET, u.as_str(), None, &extra).await?;
        let msgs: Vec<Value> = raw
            .get("value")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|m| {
                        let from = m.pointer("/from/emailAddress").map(|ea| {
                            let n = ea.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            let a = ea.get("address").and_then(|v| v.as_str()).unwrap_or("");
                            if !n.is_empty() && n != a { format!("{n} <{a}>") } else { a.to_string() }
                        });
                        json!({
                            "id": m["id"],
                            "receivedDateTime": m["receivedDateTime"],
                            "subject": m["subject"],
                            "from": from,
                            "to": format_recipients(m.get("toRecipients").and_then(|v| v.as_array())),
                            "cc": format_recipients(m.get("ccRecipients").and_then(|v| v.as_array())),
                            "isRead": m["isRead"],
                            "isDraft": m["isDraft"],
                            "hasAttachments": m["hasAttachments"],
                            "conversationId": m["conversationId"],
                            "preview": m["bodyPreview"]
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(json!({ "count": msgs.len(), "messages": msgs }))
    }

    pub async fn get_mail_message(&self, args: &Value) -> Result<Value> {
        let id = args
            .get("message_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("message_id is required"))?;
        let seg = validate_segment(id, "message_id")?;
        let prefer_text = args.get("prefer_text").and_then(|v| v.as_bool()).unwrap_or(true);

        let mut u = build_graph_url(&["me", "messages", seg])?;
        u.query_pairs_mut().append_pair(
            "$select",
            "id,subject,from,toRecipients,ccRecipients,bccRecipients,receivedDateTime,sentDateTime,isRead,isDraft,hasAttachments,conversationId,webLink,body",
        );

        let headers: Vec<(&str, &str)> = if prefer_text {
            vec![("Prefer", "outlook.body-content-type=\"text\"")]
        } else {
            vec![]
        };
        let m = self.call(Method::GET, u.as_str(), None, &headers).await?;
        let raw_body = m.pointer("/body/content").and_then(|v| v.as_str()).unwrap_or("");
        let body_type = m.pointer("/body/contentType").and_then(|v| v.as_str()).unwrap_or("text");
        let body = if prefer_text && body_type.eq_ignore_ascii_case("html") {
            strip_html(raw_body)
        } else {
            raw_body.to_string()
        };

        Ok(json!({
            "id": m["id"],
            "subject": m["subject"],
            "receivedDateTime": m["receivedDateTime"],
            "sentDateTime": m["sentDateTime"],
            "from": m.pointer("/from/emailAddress"),
            "to": format_recipients(m.get("toRecipients").and_then(|v| v.as_array())),
            "cc": format_recipients(m.get("ccRecipients").and_then(|v| v.as_array())),
            "bcc": format_recipients(m.get("bccRecipients").and_then(|v| v.as_array())),
            "isRead": m["isRead"],
            "isDraft": m["isDraft"],
            "hasAttachments": m["hasAttachments"],
            "conversationId": m["conversationId"],
            "webLink": m["webLink"],
            "bodyType": body_type,
            "body": body
        }))
    }

    pub async fn send_mail(&self, args: &Value) -> Result<Value> {
        let to = args.get("to").map(to_graph_recipients).unwrap_or_default();
        if to.is_empty() {
            bail!("to is required (list of email addresses)");
        }
        let subject = args
            .get("subject")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("subject is required"))?;
        let body = args
            .get("body")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("body is required"))?;
        let ctype = if args
            .get("content_type")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("html"))
        {
            "HTML"
        } else {
            "Text"
        };
        let save_to_sent = args.get("save_to_sent").and_then(|v| v.as_bool()).unwrap_or(true);

        let mut msg = json!({
            "subject": subject,
            "body": { "contentType": ctype, "content": body },
            "toRecipients": to
        });
        if let Some(cc) = args.get("cc").map(to_graph_recipients) {
            if !cc.is_empty() {
                msg["ccRecipients"] = json!(cc);
            }
        }
        if let Some(bcc) = args.get("bcc").map(to_graph_recipients) {
            if !bcc.is_empty() {
                msg["bccRecipients"] = json!(bcc);
            }
        }

        self.call(
            Method::POST,
            &format!("{GRAPH_BASE}/me/sendMail"),
            Some(json!({ "message": msg, "saveToSentItems": save_to_sent })),
            &[],
        )
        .await?;

        Ok(json!({ "ok": true, "sent": true, "subject": subject }))
    }

    pub async fn update_mail_message(&self, args: &Value) -> Result<Value> {
        let id = args
            .get("message_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("message_id is required"))?;
        let seg = validate_segment(id, "message_id")?;

        let mut patch = serde_json::Map::new();
        if let Some(ir) = args.get("is_read").and_then(|v| v.as_bool()) {
            patch.insert("isRead".into(), json!(ir));
        }
        if let Some(sub) = args.get("subject").and_then(|v| v.as_str()) {
            patch.insert("subject".into(), json!(sub));
        }
        if let Some(b) = args.get("body").and_then(|v| v.as_str()) {
            let ctype = if args
                .get("content_type")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("html"))
            {
                "HTML"
            } else {
                "Text"
            };
            patch.insert("body".into(), json!({ "contentType": ctype, "content": b }));
        }
        if let Some(to) = args.get("to") {
            patch.insert("toRecipients".into(), json!(to_graph_recipients(to)));
        }
        if let Some(cc) = args.get("cc") {
            patch.insert("ccRecipients".into(), json!(to_graph_recipients(cc)));
        }
        if let Some(cats) = args.get("categories").and_then(|v| v.as_array()) {
            patch.insert("categories".into(), json!(cats));
        }
        if patch.is_empty() {
            bail!("No update fields provided");
        }

        let u = build_graph_url(&["me", "messages", seg])?;
        let updated = self
            .call(Method::PATCH, u.as_str(), Some(Value::Object(patch)), &[])
            .await?;

        Ok(json!({
            "ok": true,
            "id": updated["id"],
            "subject": updated["subject"],
            "isRead": updated["isRead"],
            "webLink": updated["webLink"]
        }))
    }

    pub async fn create_reply_all_draft(&self, args: &Value) -> Result<Value> {
        let id = args
            .get("message_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("message_id is required"))?;
        let seg = validate_segment(id, "message_id")?;
        let comment = args.get("comment").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
        let reply_body = args.get("body").and_then(|v| v.as_str()).filter(|s| !s.is_empty());

        if comment.is_some() && reply_body.is_some() {
            bail!("Pass either `body` or `comment`, not both");
        }

        let create_body = if let Some(c) = comment {
            json!({ "comment": c })
        } else {
            json!({})
        };

        let create_u = build_graph_url(&["me", "messages", seg, "createReplyAll"])?;
        let mut draft = self
            .call(Method::POST, create_u.as_str(), Some(create_body), &[])
            .await?;

        if let Some(reply_body) = reply_body {
            let draft_id = draft
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("Draft missing id"))?
                .to_string();
            let draft_seg = validate_segment(&draft_id, "draft_id")?;
            let existing = draft
                .pointer("/body/content")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let existing_is_html = draft
                .pointer("/body/contentType")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("html"));
            let reply_is_html = args
                .get("content_type")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("html"));
            let formatted_reply = if reply_is_html {
                reply_body.to_string()
            } else {
                let escaped = escape_html(reply_body)
                    .replace("\r\n", "<br>")
                    .replace('\n', "<br>");
                format!("<div style=\"font-family:Calibri,Arial,sans-serif;font-size:11pt\">{escaped}</div><br>")
            };
            let merged = merge_reply_html(&formatted_reply, existing, existing_is_html);
            let patch_u = build_graph_url(&["me", "messages", draft_seg])?;
            draft = self
                .call(
                    Method::PATCH,
                    patch_u.as_str(),
                    Some(json!({ "body": { "contentType": "HTML", "content": merged } })),
                    &[],
                )
                .await?;
        }

        Ok(json!({
            "ok": true,
            "draftId": draft["id"],
            "subject": draft["subject"],
            "to": format_recipients(draft.get("toRecipients").and_then(|v| v.as_array())),
            "cc": format_recipients(draft.get("ccRecipients").and_then(|v| v.as_array())),
            "webLink": draft["webLink"]
        }))
    }

    pub async fn list_chats(&self, args: &Value) -> Result<Value> {
        let top = args.get("top").and_then(|v| v.as_u64()).unwrap_or(20).clamp(1, 50);
        let mut u = build_graph_url(&["me", "chats"])?;
        {
            let mut q = u.query_pairs_mut();
            q.append_pair("$top", &top.to_string());
            q.append_pair("$expand", "members,lastMessagePreview");
            if let Some(ct) = args.get("chat_type").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                if !matches!(ct, "oneOnOne" | "group" | "meeting") {
                    bail!("Invalid chat_type {ct:?}: expected oneOnOne, group, or meeting");
                }
                q.append_pair("$filter", &format!("chatType eq '{ct}'"));
            }
        }

        let raw = self.call(Method::GET, u.as_str(), None, &[]).await?;
        let chats: Vec<Value> = raw
            .get("value")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|c| {
                        let members: Vec<String> = c
                            .get("members")
                            .and_then(|v| v.as_array())
                            .map(|ms| {
                                ms.iter()
                                    .filter_map(|m| m.get("displayName").and_then(|v| v.as_str()).map(|s| s.to_string()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let preview_raw = c
                            .pointer("/lastMessagePreview/body/content")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let preview = strip_html(preview_raw);
                        json!({
                            "id": c["id"],
                            "topic": c["topic"],
                            "chatType": c["chatType"],
                            "lastUpdated": c["lastUpdatedDateTime"],
                            "members": members,
                            "lastMessageFrom": c.pointer("/lastMessagePreview/from/user/displayName"),
                            "lastMessagePreview": preview.chars().take(200).collect::<String>()
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(json!({ "count": chats.len(), "chats": chats }))
    }

    pub async fn list_chat_messages(&self, args: &Value) -> Result<Value> {
        let chat_id = args
            .get("chat_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("chat_id is required"))?;
        let seg = validate_segment(chat_id, "chat_id")?;
        let top = args.get("top").and_then(|v| v.as_u64()).unwrap_or(25).clamp(1, 50);

        let mut u = build_graph_url(&["me", "chats", seg, "messages"])?;
        u.query_pairs_mut().append_pair("$top", &top.to_string());
        let raw = self.call(Method::GET, u.as_str(), None, &[]).await?;

        let messages: Vec<Value> = raw
            .get("value")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter(|m| m.get("messageType").and_then(|v| v.as_str()) == Some("message"))
                    .map(|m| {
                        let body_raw = m.pointer("/body/content").and_then(|v| v.as_str()).unwrap_or("");
                        let ctype = m.pointer("/body/contentType").and_then(|v| v.as_str()).unwrap_or("text");
                        let text = if ctype.eq_ignore_ascii_case("html") {
                            strip_html(body_raw)
                        } else {
                            body_raw.to_string()
                        };
                        json!({
                            "id": m["id"],
                            "createdDateTime": m["createdDateTime"],
                            "from": m.pointer("/from/user/displayName"),
                            "body": text
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(json!({ "chatId": chat_id, "count": messages.len(), "messages": messages }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_html_handles_comments_self_closing_and_no_double_decode() {
        let h = "<!--[if mso]>ignore<![endif]--><style/>Hello &amp;lt;world&amp;gt; <br>Line 2";
        assert_eq!(strip_html(h), "Hello &lt;world&gt;\nLine 2");
    }

    #[test]
    fn merge_reply_html_injects_inside_body_and_escapes_text() {
        let html = "<html><body><p>Old</p></body></html>";
        let merged = merge_reply_html("<div>New</div>", html, true);
        assert_eq!(merged, "<html><body><div>New</div><p>Old</p></body></html>");

        let plain = merge_reply_html("<div>New</div>", "<script>alert(1)</script>", false);
        assert!(plain.contains("&lt;script&gt;"));
        assert!(!plain.contains("<script>"));
    }
}
