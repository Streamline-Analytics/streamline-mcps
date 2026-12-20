mod adf;
mod jira;

use anyhow::{Result, bail};
use jira::{JiraClient, JiraCreds, save_keychain, validate_base_url};
use mcp_common::guard::{GuardDecision, ToolOutputGuard, block_notice, flag_prefix};
use mcp_common::{ToolDef, ToolResult, run_stdio_server};
use serde_json::{Value, json};
use std::io::Read;
use std::sync::Arc;

fn build_tools() -> Vec<ToolDef> {
    vec![
        ToolDef::new(
            "whoami",
            "Return current Jira user, accessible projects, Agile boards, and API token expiry status.",
            json!({ "type": "object", "properties": {} }),
        ),
        ToolDef::new(
            "search",
            "Search Jira issues with JQL using REST API v3 (/rest/api/3/search/jql). Returns compact issue rows.",
            json!({
                "type": "object",
                "properties": {
                    "jql": { "type": "string", "description": "JQL query, e.g. 'project = ENG AND sprint in openSprints() ORDER BY updated DESC'" },
                    "max_results": { "type": "integer", "description": "Max rows (1-100, default 25)" },
                    "next_page_token": { "type": "string", "description": "Pagination token from previous search" }
                },
                "required": ["jql"]
            }),
        ),
        ToolDef::new(
            "get_issue",
            "Get full issue details with Markdown description, plus comments, available transitions, and optional worklogs in one call.",
            json!({
                "type": "object",
                "properties": {
                    "issue_key": { "type": "string", "description": "Issue key, e.g. ENG-123" },
                    "include_comments": { "type": "boolean", "description": "Include comments as Markdown (default true)" },
                    "include_transitions": { "type": "boolean", "description": "Include available workflow transitions (default true)" },
                    "include_worklogs": { "type": "boolean", "description": "Include worklogs (default false)" }
                },
                "required": ["issue_key"]
            }),
        ),
        ToolDef::new(
            "create_issue",
            "Create a Jira issue with Markdown description. Defaults assignee='me'. Pass sprint_id='active' to attach the open sprint.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string", "description": "Project key (e.g. ENG, OPS)" },
                    "summary": { "type": "string" },
                    "description": { "type": "string", "description": "Markdown description" },
                    "issue_type": { "type": "string", "description": "Default: Task" },
                    "assignee": { "type": "string", "description": "'me' (default), accountId, or 'unassigned'" },
                    "sprint_id": { "description": "Integer sprint ID or 'active'" },
                    "parent_key": { "type": "string" },
                    "priority": { "type": "string" },
                    "labels": { "type": "array", "items": { "type": "string" } },
                    "transition_to": { "type": "string", "description": "Optional status to transition into immediately (e.g. 'In Progress')" }
                },
                "required": ["project", "summary"]
            }),
        ),
        ToolDef::new(
            "edit_issue",
            "Edit fields on an existing Jira issue (summary, Markdown description, assignee, sprint_id, labels, priority, parent_key).",
            json!({
                "type": "object",
                "properties": {
                    "issue_key": { "type": "string" },
                    "summary": { "type": "string" },
                    "description": { "type": "string", "description": "Markdown description" },
                    "assignee": { "description": "'me', accountId, or null" },
                    "sprint_id": { "description": "Integer sprint ID, 'active', or null" },
                    "labels": { "type": "array", "items": { "type": "string" } },
                    "priority": { "type": "string" },
                    "parent_key": { "type": "string" },
                    "extra_fields": { "type": "object", "description": "Additional raw Jira fields" }
                },
                "required": ["issue_key"]
            }),
        ),
        ToolDef::new(
            "comment",
            "Add a Markdown comment to a Jira issue, or update an existing comment when comment_id is provided.",
            json!({
                "type": "object",
                "properties": {
                    "issue_key": { "type": "string" },
                    "body": { "type": "string", "description": "Markdown comment body" },
                    "comment_id": { "type": "string", "description": "Optional existing comment ID to edit in place" }
                },
                "required": ["issue_key", "body"]
            }),
        ),
        ToolDef::new(
            "transition",
            "Transition a Jira issue by target status name (e.g. 'In Progress', 'In Review', 'Done') or transition ID. Optionally posts a Markdown comment atomically.",
            json!({
                "type": "object",
                "properties": {
                    "issue_key": { "type": "string" },
                    "status": { "type": "string", "description": "Target status name or transition ID" },
                    "comment": { "type": "string", "description": "Optional Markdown comment attached to the transition" }
                },
                "required": ["issue_key", "status"]
            }),
        ),
        ToolDef::new(
            "worklog",
            "List, add, or edit time worklogs on a Jira issue.",
            json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "add", "edit"] },
                    "issue_key": { "type": "string" },
                    "time_spent": { "type": "string", "description": "Jira duration string, e.g. '1h 30m' or '45m' (required for add/edit)" },
                    "started": { "type": "string", "description": "Optional ISO timestamp e.g. 2026-12-16T09:00:00.000+1100" },
                    "comment": { "type": "string", "description": "Optional Markdown note" },
                    "worklog_id": { "type": "string", "description": "Required for edit" }
                },
                "required": ["action", "issue_key"]
            }),
        ),
        ToolDef::new(
            "sprints",
            "List Agile sprints for a project or board.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string", "description": "Project key (e.g. ENG, OPS)" },
                    "board_id": { "type": "integer" },
                    "state": { "type": "string", "description": "Comma-separated: active,future,closed (default active,future)" }
                }
            }),
        ),
        ToolDef::new(
            "attach_file",
            "Upload one or more local files (e.g. PNG/JPG screenshots, PDFs, CSVs, XLSX) as attachments to a Jira issue. Uses multipart POST /rest/api/3/issue/{key}/attachments with X-Atlassian-Token: no-check. Optionally posts a Markdown comment referencing them.",
            json!({
                "type": "object",
                "properties": {
                    "issue_key": { "type": "string", "description": "Issue key, e.g. SCRUM-927" },
                    "file_path": { "type": "string", "description": "Single local file path to upload (e.g. /tmp/screenshot.png or ~/.cache/pbi-qa/page.png)" },
                    "file_paths": { "type": "array", "items": { "type": "string" }, "description": "Multiple local file paths to upload (max 10, <=25 MiB each)" },
                    "filename": { "type": "string", "description": "Optional override filename (only valid when uploading a single file)" },
                    "comment": { "type": "string", "description": "Optional Markdown comment posted after uploading" }
                },
                "required": ["issue_key"]
            }),
        ),
        ToolDef::new(
            "manage_sprint",
            "Create, start, close a sprint, or move issues into a sprint. Confirm with user before creating/closing sprints.",
            json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["create", "start", "close", "move_issues"] },
                    "board_id": { "type": "integer", "description": "Required for create" },
                    "sprint_id": { "type": "integer", "description": "Required for start/close/move_issues" },
                    "name": { "type": "string" },
                    "start_date": { "type": "string" },
                    "end_date": { "type": "string" },
                    "goal": { "type": "string" },
                    "issue_keys": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["action"]
            }),
        ),
    ]
}

async fn screen_jira_result(
    guard: &ToolOutputGuard,
    tool_name: &str,
    mut val: Value,
) -> Result<Value> {
    match tool_name {
        "get_issue" => {
            let key = val.get("key").and_then(|v| v.as_str()).unwrap_or("unknown").to_string();
            let summary = val.get("summary").and_then(|v| v.as_str()).unwrap_or("");
            let desc = val.get("description").and_then(|v| v.as_str()).unwrap_or("");
            let mut items = vec![(
                format!("jira://issue/{key}"),
                format!("Summary: {summary}\n\n{desc}"),
            )];
            let comment_count = val
                .get("comments")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            if let Some(comments) = val.get("comments").and_then(|v| v.as_array()) {
                for (idx, c) in comments.iter().enumerate() {
                    let cid = c.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let body = c.get("body").and_then(|v| v.as_str()).unwrap_or("");
                    items.push((
                        format!("jira://issue/{key}/comment/{}", if cid.is_empty() { idx.to_string() } else { cid.to_string() }),
                        body.to_string(),
                    ));
                }
            }
            let decisions = guard.scan_batch(&items).await?;
            let mut iter = decisions.into_iter();
            let (mut safe, mut flagged, mut blocked) = (0usize, 0usize, 0usize);
            if let Some(dec) = iter.next() {
                match dec {
                    GuardDecision::Safe(_) => safe += 1,
                    GuardDecision::Flag(v) => {
                        flagged += 1;
                        let p = flag_prefix(&v);
                        let d = val.get("description").and_then(|x| x.as_str()).unwrap_or("");
                        val["description"] = json!(format!("{p}\n\n{d}"));
                    }
                    GuardDecision::Block(v) => {
                        blocked += 1;
                        val["description"] = json!(block_notice(&v));
                    }
                    GuardDecision::Unscanned(_) => {}
                }
            }
            if comment_count > 0 {
                if let Some(comments) = val.get_mut("comments").and_then(|v| v.as_array_mut()) {
                    for (c, dec) in comments.iter_mut().zip(iter) {
                        match dec {
                            GuardDecision::Safe(_) => safe += 1,
                            GuardDecision::Flag(v) => {
                                flagged += 1;
                                let p = flag_prefix(&v);
                                let body = c.get("body").and_then(|x| x.as_str()).unwrap_or("");
                                c["body"] = json!(format!("{p}\n\n{body}"));
                                c["guard_verdict"] = json!("flag");
                            }
                            GuardDecision::Block(v) => {
                                blocked += 1;
                                c["body"] = json!(block_notice(&v));
                                c["guard_verdict"] = json!("block");
                            }
                            GuardDecision::Unscanned(_) => {
                                c["guard_verdict"] = json!("unscanned");
                            }
                        }
                    }
                }
            }
            val["guard"] = json!({"enabled": true, "safe": safe, "flagged": flagged, "blocked": blocked});
        }
        "search" => {
            let Some(issues) = val.get_mut("issues").and_then(|v| v.as_array_mut()) else {
                return Ok(val);
            };
            let items: Vec<(String, String)> = issues
                .iter()
                .map(|iss| {
                    let key = iss.get("key").and_then(|v| v.as_str()).unwrap_or("unknown");
                    let summary = iss.get("summary").and_then(|v| v.as_str()).unwrap_or("");
                    (format!("jira://search/{key}"), summary.to_string())
                })
                .collect();
            let decisions = guard.scan_batch(&items).await?;
            let (mut safe, mut flagged, mut blocked) = (0usize, 0usize, 0usize);
            for (iss, dec) in issues.iter_mut().zip(decisions.into_iter()) {
                match dec {
                    GuardDecision::Safe(_) => safe += 1,
                    GuardDecision::Flag(v) => {
                        flagged += 1;
                        let p = flag_prefix(&v);
                        let s = iss.get("summary").and_then(|x| x.as_str()).unwrap_or("");
                        iss["summary"] = json!(format!("{p} {s}"));
                        iss["guard_verdict"] = json!("flag");
                    }
                    GuardDecision::Block(v) => {
                        blocked += 1;
                        iss["summary"] = json!(block_notice(&v));
                        iss["guard_verdict"] = json!("block");
                    }
                    GuardDecision::Unscanned(_) => {
                        iss["guard_verdict"] = json!("unscanned");
                    }
                }
            }
            val["guard"] = json!({"enabled": true, "safe": safe, "flagged": flagged, "blocked": blocked});
        }
        _ => {}
    }
    Ok(val)
}

async fn handle_tool(
    client: Arc<JiraClient>,
    guard: Option<Arc<ToolOutputGuard>>,
    name: String,
    args: Value,
) -> ToolResult {
    let res: Result<Value> = match name.as_str() {
        "whoami" => client.whoami().await,
        "search" => {
            let jql = args.get("jql").and_then(|v| v.as_str()).unwrap_or("");
            if jql.trim().is_empty() {
                return ToolResult::error("jql is required");
            }
            let max = args
                .get("max_results")
                .and_then(|v| v.as_u64())
                .unwrap_or(25)
                .clamp(1, 100) as u32;
            let npt = args.get("next_page_token").and_then(|v| v.as_str());
            client.search(jql, max, npt).await
        }
        "get_issue" => {
            let key = args.get("issue_key").and_then(|v| v.as_str()).unwrap_or("");
            let comments = args.get("include_comments").and_then(|v| v.as_bool()).unwrap_or(true);
            let transitions = args.get("include_transitions").and_then(|v| v.as_bool()).unwrap_or(true);
            let worklogs = args.get("include_worklogs").and_then(|v| v.as_bool()).unwrap_or(false);
            client.get_issue(key, comments, transitions, worklogs).await
        }
        "create_issue" => client.create_issue(&args).await,
        "edit_issue" => client.edit_issue(&args).await,
        "comment" => {
            let key = args.get("issue_key").and_then(|v| v.as_str()).unwrap_or("");
            let body = args.get("body").and_then(|v| v.as_str()).unwrap_or("");
            let cid = args.get("comment_id").and_then(|v| v.as_str());
            client.comment(key, body, cid).await
        }
        "transition" => {
            let key = args.get("issue_key").and_then(|v| v.as_str()).unwrap_or("");
            let status = args.get("status").and_then(|v| v.as_str()).unwrap_or("");
            let comment = args.get("comment").and_then(|v| v.as_str());
            client.transition_issue(key, status, comment).await
        }
        "worklog" => {
            let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
            let key = args.get("issue_key").and_then(|v| v.as_str()).unwrap_or("");
            match action {
                "list" => client.list_worklogs(key).await,
                "add" | "edit" => {
                    let ts = args.get("time_spent").and_then(|v| v.as_str()).unwrap_or("");
                    if ts.trim().is_empty() {
                        return ToolResult::error("time_spent is required for add/edit");
                    }
                    let wid = args.get("worklog_id").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty());
                    if action == "edit" && wid.is_none() {
                        return ToolResult::error("worklog_id is required when action='edit'");
                    }
                    let started = args.get("started").and_then(|v| v.as_str());
                    let comment = args.get("comment").and_then(|v| v.as_str());
                    client.add_or_edit_worklog(key, ts, started, comment, wid).await
                }
                other => return ToolResult::error(format!("Unknown worklog action: {other}")),
            }
        }
        "sprints" => {
            let project = args.get("project").and_then(|v| v.as_str());
            let board_id = args.get("board_id").and_then(|v| v.as_i64());
            let state = args.get("state").and_then(|v| v.as_str()).unwrap_or("active,future");
            client.list_sprints(board_id, project, state).await
        }
        "attach_file" => {
            let key = args.get("issue_key").and_then(|v| v.as_str()).unwrap_or("");
            let mut paths: Vec<String> = Vec::new();
            if let Some(p) = args.get("file_path").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                paths.push(p.to_string());
            }
            if let Some(arr) = args.get("file_paths").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str().filter(|s| !s.trim().is_empty()) {
                        paths.push(s.to_string());
                    }
                }
            }
            let filename = args.get("filename").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty());
            let comment = args.get("comment").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty());
            client.attach_files(key, &paths, filename, comment).await
        }
        "manage_sprint" => client.manage_sprint(&args).await,
        other => return ToolResult::error(format!("Unknown tool: {other}")),
    };

    let res = match (res, guard) {
        (Ok(val), Some(g)) => screen_jira_result(&g, &name, val).await,
        (other, _) => other,
    };

    match res {
        Ok(val) => ToolResult::json(&val),
        Err(e) => ToolResult::error(format!("{e:#}")),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("mcp");

    match cmd {
        "me" => {
            let creds = JiraCreds::load()?;
            let client = JiraClient::new(creds)?;
            let out = client.whoami().await?;
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        "set-token" => {
            let mut email = std::env::var("ATLASSIAN_EMAIL").unwrap_or_default();
            let mut url = std::env::var("JIRA_BASE_URL").unwrap_or_default();
            let mut expires: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--email" => {
                        if i + 1 >= args.len() {
                            bail!("--email requires a value");
                        }
                        email = args[i + 1].clone();
                        i += 2;
                    }
                    "--url" => {
                        if i + 1 >= args.len() {
                            bail!("--url requires a value");
                        }
                        url = args[i + 1].clone();
                        i += 2;
                    }
                    "--expires" => {
                        if i + 1 >= args.len() {
                            bail!("--expires requires YYYY-MM-DD");
                        }
                        expires = Some(args[i + 1].clone());
                        i += 2;
                    }
                    other => bail!("Unknown flag: {other}"),
                }
            }
            if email.trim().is_empty() || url.trim().is_empty() {
                bail!("--email and --url (or ATLASSIAN_EMAIL / JIRA_BASE_URL env) are required");
            }
            let base_url = validate_base_url(&url)?;
            eprint!("Paste Jira API token (then Ctrl-D): ");
            let mut token = String::new();
            std::io::stdin().read_to_string(&mut token)?;
            let token = token.trim().to_string();
            if token.is_empty() {
                bail!("Token cannot be empty");
            }
            let creds = JiraCreds {
                email: email.trim().to_string(),
                token,
                base_url,
                cloud_id: None,
                expires,
            };
            let client = JiraClient::new(creds.clone())?;
            let me = client.myself().await?;
            tokio::task::spawn_blocking(move || save_keychain(&creds)).await??;
            eprintln!(
                "Saved to macOS Keychain for {} <{}>",
                me["displayName"].as_str().unwrap_or("?"),
                me["emailAddress"].as_str().unwrap_or("?")
            );
            Ok(())
        }
        "mcp" | "--stdio" => {
            let creds = JiraCreds::load()?;
            let client = Arc::new(JiraClient::new(creds)?);
            let guard = ToolOutputGuard::from_env()?.map(Arc::new);
            run_stdio_server(
                "streamline-jira-mcp",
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
            eprintln!("Usage: jira-mcp [mcp | me | set-token --email <email> --url <https://...> --expires YYYY-MM-DD]");
            bail!("Unknown subcommand: {other}");
        }
    }
}
