mod auth;
mod graph;

use anyhow::Result;
use auth::{OAuthConfig, interactive_login, load_token_keychain};
use graph::GraphClient;
use mcp_common::guard::{GuardDecision, ToolOutputGuard, block_notice, flag_prefix};
use mcp_common::{ToolDef, ToolResult, run_stdio_server};
use serde_json::{Value, json};
use std::sync::Arc;

fn build_tools() -> Vec<ToolDef> {
    vec![
        ToolDef::new(
            "list_mail_messages",
            "List or search Outlook mail messages. Omit folder for all mail, or pass inbox/sentitems/drafts. Do not combine search and filter.",
            json!({
                "type": "object",
                "properties": {
                    "search": { "type": "string", "description": "Free-text or KQL search (e.g. 'from:alice invoice')" },
                    "filter": { "type": "string", "description": "OData $filter (e.g. 'isRead eq false'); cannot be combined with search" },
                    "folder": { "type": "string", "description": "Well-known folder name (inbox, sentitems, drafts) or ID" },
                    "top": { "type": "integer", "description": "Max messages (1-50, default 15)" }
                }
            }),
        ),
        ToolDef::new(
            "get_mail_message",
            "Read a full Outlook email by message_id (returns clean text by default).",
            json!({
                "type": "object",
                "properties": {
                    "message_id": { "type": "string" },
                    "prefer_text": { "type": "boolean", "description": "Return clean text instead of raw HTML (default true)" }
                },
                "required": ["message_id"]
            }),
        ),
        ToolDef::new(
            "create_draft",
            "Create a new standalone Outlook email draft in the Drafts folder (does not send).",
            json!({
                "type": "object",
                "properties": {
                    "to": { "type": "array", "items": { "type": "string" }, "description": "Recipient email addresses" },
                    "cc": { "type": "array", "items": { "type": "string" } },
                    "bcc": { "type": "array", "items": { "type": "string" } },
                    "subject": { "type": "string" },
                    "body": { "type": "string" },
                    "content_type": { "type": "string", "enum": ["text", "html"], "description": "Default: text" }
                },
                "required": ["subject", "body"]
            }),
        ),
        ToolDef::new(
            "send_mail",
            "Send a new Outlook email.",
            json!({
                "type": "object",
                "properties": {
                    "to": { "type": "array", "items": { "type": "string" }, "description": "Recipient email addresses" },
                    "cc": { "type": "array", "items": { "type": "string" } },
                    "bcc": { "type": "array", "items": { "type": "string" } },
                    "subject": { "type": "string" },
                    "body": { "type": "string" },
                    "content_type": { "type": "string", "enum": ["text", "html"], "description": "Default: text" },
                    "save_to_sent": { "type": "boolean", "description": "Default: true" }
                },
                "required": ["to", "subject", "body"]
            }),
        ),
        ToolDef::new(
            "update_mail_message",
            "Update an Outlook message or draft (mark read/unread, edit draft subject/body/recipients, or set categories).",
            json!({
                "type": "object",
                "properties": {
                    "message_id": { "type": "string" },
                    "is_read": { "type": "boolean" },
                    "subject": { "type": "string" },
                    "body": { "type": "string" },
                    "content_type": { "type": "string", "enum": ["text", "html"], "description": "Default: text" },
                    "to": { "type": "array", "items": { "type": "string" } },
                    "cc": { "type": "array", "items": { "type": "string" } },
                    "bcc": { "type": "array", "items": { "type": "string" } },
                    "categories": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["message_id"]
            }),
        ),
        ToolDef::new(
            "create_reply_draft",
            "Create a 1-on-1 reply draft to the sender only (not reply-all). Pass body OR comment (not both) to prepend your reply above the quoted thread.",
            json!({
                "type": "object",
                "properties": {
                    "message_id": { "type": "string", "description": "Original message ID to reply to" },
                    "body": { "type": "string", "description": "Reply text/HTML to prepend above the quoted email" },
                    "content_type": { "type": "string", "enum": ["text", "html"], "description": "Default: text" },
                    "comment": { "type": "string", "description": "Optional simple Graph reply comment (mutually exclusive with body)" }
                },
                "required": ["message_id"]
            }),
        ),
        ToolDef::new(
            "create_reply_all_draft",
            "Create a reply-all draft in-thread keeping all CC recipients. Pass body OR comment (not both) to prepend your reply above the quoted thread.",
            json!({
                "type": "object",
                "properties": {
                    "message_id": { "type": "string", "description": "Original message ID to reply-all to" },
                    "body": { "type": "string", "description": "Reply text/HTML to prepend above the quoted email" },
                    "content_type": { "type": "string", "enum": ["text", "html"], "description": "Default: text" },
                    "comment": { "type": "string", "description": "Optional simple Graph reply comment (mutually exclusive with body)" }
                },
                "required": ["message_id"]
            }),
        ),
        ToolDef::new(
            "create_forward_draft",
            "Create a forward draft of an email (does not send). Optionally set to/cc/bcc recipients and prepend body OR comment above the forwarded message.",
            json!({
                "type": "object",
                "properties": {
                    "message_id": { "type": "string", "description": "Original message ID to forward" },
                    "to": { "type": "array", "items": { "type": "string" }, "description": "Recipient email addresses" },
                    "cc": { "type": "array", "items": { "type": "string" } },
                    "bcc": { "type": "array", "items": { "type": "string" } },
                    "body": { "type": "string", "description": "Text/HTML to prepend above the forwarded email" },
                    "content_type": { "type": "string", "enum": ["text", "html"], "description": "Default: text" },
                    "comment": { "type": "string", "description": "Optional simple Graph forward comment (mutually exclusive with body)" }
                },
                "required": ["message_id"]
            }),
        ),
        ToolDef::new(
            "send_draft",
            "Send an existing Outlook draft by message_id (preserves thread headers and any attached files).",
            json!({
                "type": "object",
                "properties": {
                    "message_id": { "type": "string", "description": "Draft message ID to send" }
                },
                "required": ["message_id"]
            }),
        ),
        ToolDef::new(
            "mail_attachments",
            "List attachments on an email, download an attachment to disk (screens text attachments via streamline-guard), or attach a local file (up to 25 MiB) to a draft.",
            json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "download", "add"] },
                    "message_id": { "type": "string", "description": "Message or draft ID" },
                    "attachment_id": { "type": "string", "description": "Required for action='download'" },
                    "save_path": { "type": "string", "description": "Optional local path for action='download' (default: ~/.cache/outlook-attachments/)" },
                    "file_path": { "type": "string", "description": "Required local file path for action='add'" },
                    "name": { "type": "string", "description": "Optional override filename for action='add'" },
                    "content_type": { "type": "string", "description": "Optional MIME type override for action='add'" }
                },
                "required": ["action", "message_id"]
            }),
        ),
        ToolDef::new(
            "list_chats",
            "List Microsoft Teams chats with participants and last message preview.",
            json!({
                "type": "object",
                "properties": {
                    "top": { "type": "integer", "description": "Max chats (1-50, default 20)" },
                    "chat_type": { "type": "string", "enum": ["oneOnOne", "group", "meeting"] }
                }
            }),
        ),
        ToolDef::new(
            "list_chat_messages",
            "Read recent messages from a Microsoft Teams chat.",
            json!({
                "type": "object",
                "properties": {
                    "chat_id": { "type": "string" },
                    "top": { "type": "integer", "description": "Max messages (1-50, default 25)" }
                },
                "required": ["chat_id"]
            }),
        ),
    ]
}

async fn screen_outlook_result(
    guard: &ToolOutputGuard,
    tool_name: &str,
    mut val: Value,
) -> Result<Value> {
    match tool_name {
        "get_mail_message" => {
            let id = val.get("id").and_then(|v| v.as_str()).unwrap_or("unknown");
            let subj = val.get("subject").and_then(|v| v.as_str()).unwrap_or("");
            let body = val.get("body").and_then(|v| v.as_str()).unwrap_or("");
            let combined = format!("Subject: {subj}\n\n{body}");
            match guard.scan_text(&format!("outlook://mail/{id}"), &combined).await? {
                GuardDecision::Safe(v) => {
                    val["guard"] = json!({"verdict": "safe", "score": v.score});
                }
                GuardDecision::Flag(v) => {
                    let p = flag_prefix(&v);
                    val["body"] = json!(format!("{p}\n\n{body}"));
                    val["guard"] = json!({"verdict": "flag", "score": v.score, "category": v.category});
                }
                GuardDecision::Block(v) => {
                    let notice = block_notice(&v);
                    val["subject"] = json!("[REDACTED by streamline-guard]");
                    val["body"] = json!(notice);
                    val["guard"] = json!({"verdict": "block", "score": v.score, "category": v.category, "blocked": true});
                }
                GuardDecision::Unscanned(err) => {
                    val["guard"] = json!({"verdict": "unscanned", "warning": "streamline-guard unreachable", "error": err});
                }
            }
        }
        "list_mail_messages" | "list_chat_messages" => {
            let is_mail = tool_name == "list_mail_messages";
            let Some(arr) = val.get_mut("messages").and_then(|v| v.as_array_mut()) else {
                return Ok(val);
            };
            let items: Vec<(String, String)> = arr
                .iter()
                .map(|m| {
                    let id = m.get("id").and_then(|v| v.as_str()).unwrap_or("unknown");
                    if is_mail {
                        let subj = m.get("subject").and_then(|v| v.as_str()).unwrap_or("");
                        let prev = m.get("preview").and_then(|v| v.as_str()).unwrap_or("");
                        (format!("outlook://mail-preview/{id}"), format!("Subject: {subj}\n\n{prev}"))
                    } else {
                        let body = m.get("body").and_then(|v| v.as_str()).unwrap_or("");
                        (format!("outlook://teams-msg/{id}"), body.to_string())
                    }
                })
                .collect();
            let decisions = guard.scan_batch(&items).await?;
            let (mut safe, mut flagged, mut blocked) = (0usize, 0usize, 0usize);
            for (m, dec) in arr.iter_mut().zip(decisions.into_iter()) {
                match dec {
                    GuardDecision::Safe(_) => safe += 1,
                    GuardDecision::Flag(v) => {
                        flagged += 1;
                        let p = flag_prefix(&v);
                        if is_mail {
                            let prev = m.get("preview").and_then(|x| x.as_str()).unwrap_or("");
                            m["preview"] = json!(format!("{p} {prev}"));
                        } else {
                            let body = m.get("body").and_then(|x| x.as_str()).unwrap_or("");
                            m["body"] = json!(format!("{p} {body}"));
                        }
                        m["guard_verdict"] = json!("flag");
                    }
                    GuardDecision::Block(v) => {
                        blocked += 1;
                        let notice = block_notice(&v);
                        if is_mail {
                            m["subject"] = json!("[REDACTED by streamline-guard]");
                            m["preview"] = json!(notice);
                        } else {
                            m["body"] = json!(notice);
                        }
                        m["guard_verdict"] = json!("block");
                    }
                    GuardDecision::Unscanned(_) => {
                        m["guard_verdict"] = json!("unscanned");
                    }
                }
            }
            val["guard"] = json!({"enabled": true, "safe": safe, "flagged": flagged, "blocked": blocked});
        }
        "mail_attachments" => {
            if let Some(preview) = val.get("textPreview").and_then(|v| v.as_str()).map(|s| s.to_string()) {
                let att_id = val.get("attachmentId").and_then(|v| v.as_str()).unwrap_or("unknown");
                let name = val.get("name").and_then(|v| v.as_str()).unwrap_or("attachment");
                let combined = format!("Attachment: {name}\n\n{preview}");
                match guard.scan_text(&format!("outlook://attachment/{att_id}"), &combined).await? {
                    GuardDecision::Safe(v) => {
                        val["guard"] = json!({"verdict": "safe", "score": v.score});
                    }
                    GuardDecision::Flag(v) => {
                        let p = flag_prefix(&v);
                        val["textPreview"] = json!(format!("{p}\n\n{preview}"));
                        val["guard"] = json!({"verdict": "flag", "score": v.score, "category": v.category});
                    }
                    GuardDecision::Block(v) => {
                        let notice = block_notice(&v);
                        if let Some(sp) = val.get("savedPath").and_then(|p| p.as_str()) {
                            let _ = std::fs::remove_file(sp);
                        }
                        val["savedPath"] = json!(null);
                        val["textPreview"] = json!(notice);
                        val["guard"] = json!({"verdict": "block", "score": v.score, "category": v.category, "blocked": true});
                    }
                    GuardDecision::Unscanned(err) => {
                        val["guard"] = json!({"verdict": "unscanned", "warning": "streamline-guard unreachable", "error": err});
                    }
                }
            }
        }
        _ => {}
    }
    Ok(val)
}

async fn handle_tool(
    client: Arc<GraphClient>,
    guard: Option<Arc<ToolOutputGuard>>,
    name: String,
    args: Value,
) -> ToolResult {
    let res: Result<Value> = match name.as_str() {
        "list_mail_messages" => client.list_mail_messages(&args).await,
        "get_mail_message" => client.get_mail_message(&args).await,
        "create_draft" => client.create_draft(&args).await,
        "send_mail" => client.send_mail(&args).await,
        "update_mail_message" => client.update_mail_message(&args).await,
        "create_reply_draft" => client.create_reply_draft(&args).await,
        "create_reply_all_draft" => client.create_reply_all_draft(&args).await,
        "create_forward_draft" => client.create_forward_draft(&args).await,
        "send_draft" => client.send_draft(&args).await,
        "mail_attachments" => client.mail_attachments(&args).await,
        "list_chats" => client.list_chats(&args).await,
        "list_chat_messages" => client.list_chat_messages(&args).await,
        other => return ToolResult::error(format!("Unknown tool: {other}")),
    };

    let res = match (res, guard) {
        (Ok(v), Some(g)) => screen_outlook_result(&g, &name, v).await,
        (other, _) => other,
    };

    match res {
        Ok(v) => ToolResult::json(&v),
        Err(e) => ToolResult::error(format!("{e:#}")),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("mcp");
    let cfg = OAuthConfig::from_env()?;

    match cmd {
        "login" => {
            let tok = interactive_login(&cfg).await?;
            println!(
                "Signed in and saved to macOS Keychain as {}",
                tok.user_principal_name.as_deref().unwrap_or("(unknown)")
            );
            Ok(())
        }
        "status" => {
            let client = GraphClient::new(cfg)?;
            match client.me().await {
                Ok(me) => {
                    // Reload after `me()` so any refreshed expiry/scope is reflected accurately
                    let tok = load_token_keychain().ok();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "signedIn": true,
                            "user": me,
                            "expiresAt": tok.as_ref().map(|t| t.expires_at),
                            "scope": tok.as_ref().and_then(|t| t.scope.clone())
                        }))?
                    );
                }
                Err(e) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "signedIn": false, "error": format!("{e:#}") }))?
                    );
                }
            }
            Ok(())
        }
        "mcp" | "--stdio" => {
            let client = Arc::new(GraphClient::new(cfg)?);
            let guard = ToolOutputGuard::from_env()?.map(Arc::new);
            run_stdio_server(
                "streamline-outlook-mcp",
                env!("CARGO_PKG_VERSION"),
                build_tools(),
                move |name, a| {
                    let c = Arc::clone(&client);
                    let g = guard.clone();
                    handle_tool(c, g, name, a)
                },
            )
            .await
        }
        other => {
            eprintln!("Usage: outlook-mcp [mcp | login | status]");
            anyhow::bail!("Unknown subcommand: {other}");
        }
    }
}
