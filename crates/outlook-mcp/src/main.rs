mod auth;
mod graph;

use anyhow::Result;
use auth::{OAuthConfig, interactive_login, load_token_keychain};
use graph::GraphClient;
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
                    "categories": { "type": "array", "items": { "type": "string" } }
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

async fn handle_tool(client: Arc<GraphClient>, name: String, args: Value) -> ToolResult {
    let res: Result<Value> = match name.as_str() {
        "list_mail_messages" => client.list_mail_messages(&args).await,
        "get_mail_message" => client.get_mail_message(&args).await,
        "send_mail" => client.send_mail(&args).await,
        "update_mail_message" => client.update_mail_message(&args).await,
        "create_reply_all_draft" => client.create_reply_all_draft(&args).await,
        "list_chats" => client.list_chats(&args).await,
        "list_chat_messages" => client.list_chat_messages(&args).await,
        other => return ToolResult::error(format!("Unknown tool: {other}")),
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
            run_stdio_server(
                "streamline-outlook-mcp",
                env!("CARGO_PKG_VERSION"),
                build_tools(),
                move |name, a| {
                    let c = Arc::clone(&client);
                    handle_tool(c, name, a)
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
