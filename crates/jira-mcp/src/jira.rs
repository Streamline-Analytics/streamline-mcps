use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use chrono::NaiveDate;
use mcp_common::keychain;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::adf::{adf_to_markdown, markdown_to_adf};

const KEYCHAIN_SERVICE: &str = "streamline-jira-mcp";
const KEYCHAIN_ACCOUNT: &str = "default";
const DEFAULT_SPRINT_FIELD: &str = "customfield_10020";
const MAX_ATTACHMENT_BYTES: u64 = 25 * 1024 * 1024;
const MAX_ATTACHMENTS_PER_CALL: usize = 10;

#[derive(Clone, Serialize, Deserialize)]
pub struct JiraCreds {
    pub email: String,
    pub token: String,
    pub base_url: String,
    pub cloud_id: Option<String>,
    pub expires: Option<String>,
}

impl fmt::Debug for JiraCreds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JiraCreds")
            .field("email", &self.email)
            .field("token", &"<redacted>")
            .field("base_url", &self.base_url)
            .field("cloud_id", &self.cloud_id)
            .field("expires", &self.expires)
            .finish()
    }
}

pub fn validate_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let u = url::Url::parse(trimmed).with_context(|| format!("Invalid JIRA_BASE_URL: {raw:?}"))?;
    if u.scheme() != "https" {
        bail!("JIRA_BASE_URL must use https:// (got {:?})", u.scheme());
    }
    if u.host_str().is_none_or(|h| h.is_empty()) {
        bail!("JIRA_BASE_URL missing host");
    }
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() {
        bail!("JIRA_BASE_URL must not contain credentials, query, or fragment");
    }
    Ok(trimmed.to_string())
}

fn strip_env_quotes(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\''))) {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

impl JiraCreds {
    pub fn load() -> Result<Self> {
        let mut map: HashMap<String, String> = HashMap::new();

        // 1. Lowest precedence: macOS Keychain fallback
        if let Ok(kc) = read_keychain() {
            map.insert("ATLASSIAN_EMAIL".into(), kc.email);
            map.insert("ATLASSIAN_API_TOKEN".into(), kc.token);
            map.insert("JIRA_BASE_URL".into(), kc.base_url);
            if let Some(c) = kc.cloud_id {
                map.insert("JIRA_CLOUD_ID".into(), c);
            }
            if let Some(e) = kc.expires {
                map.insert("ATLASSIAN_TOKEN_EXPIRES".into(), e);
            }
        }

        // 2. Env file (defaults to ~/.config/jira-mcp/jira.env, or JIRA_ENV_FILE)
        let env_path = std::env::var("JIRA_ENV_FILE")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = std::env::var("HOME").unwrap_or_default();
                PathBuf::from(home).join(".config/jira-mcp/jira.env")
            });

        if env_path.is_file() {
            if let Ok(text) = std::fs::read_to_string(&env_path) {
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let line = line.strip_prefix("export ").unwrap_or(line).trim();
                    if let Some((k, v)) = line.split_once('=') {
                        let val = strip_env_quotes(v);
                        if !val.is_empty() {
                            map.insert(k.trim().to_string(), val);
                        }
                    }
                }
            }
        }

        // 3. Highest precedence: explicit environment variable overrides
        for key in [
            "ATLASSIAN_EMAIL",
            "ATLASSIAN_API_TOKEN",
            "JIRA_BASE_URL",
            "JIRA_CLOUD_ID",
            "ATLASSIAN_TOKEN_EXPIRES",
        ] {
            if let Ok(v) = std::env::var(key) {
                let v = v.trim().to_string();
                if !v.is_empty() {
                    map.insert(key.to_string(), v);
                }
            }
        }

        let email = map
            .get("ATLASSIAN_EMAIL")
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("Missing ATLASSIAN_EMAIL (checked env, {}, Keychain)", env_path.display()))?;
        let token = map
            .get("ATLASSIAN_API_TOKEN")
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("Missing ATLASSIAN_API_TOKEN (checked env, {}, Keychain)", env_path.display()))?;
        let raw_base = map
            .get("JIRA_BASE_URL")
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("Missing JIRA_BASE_URL (checked env, {}, Keychain)", env_path.display()))?;
        let base_url = validate_base_url(&raw_base)?;

        Ok(Self {
            email,
            token,
            base_url,
            cloud_id: map.get("JIRA_CLOUD_ID").cloned().filter(|s| !s.is_empty()),
            expires: map.get("ATLASSIAN_TOKEN_EXPIRES").cloned().filter(|s| !s.is_empty()),
        })
    }

    pub fn expiry_notice(&self) -> (String, String) {
        let Some(exp_str) = self.expires.as_deref() else {
            return (
                "unknown".into(),
                "ATLASSIAN_TOKEN_EXPIRES is not recorded. Consider minting a 365-day token and saving its expiry date.".into(),
            );
        };
        let Ok(exp_date) = NaiveDate::parse_from_str(exp_str, "%Y-%m-%d") else {
            return ("unknown".into(), format!("Unparseable ATLASSIAN_TOKEN_EXPIRES={exp_str}"));
        };
        let today = chrono::Local::now().date_naive();
        let days = (exp_date - today).num_days();
        if days < 0 {
            ("expired".into(), format!("Jira API token EXPIRED on {exp_str} ({days} days)."))
        } else if days <= 30 {
            ("warn".into(), format!("Jira API token expires in {days} day(s) ({exp_str}). Renew soon."))
        } else {
            ("ok".into(), format!("Jira API token valid until {exp_str} ({days} days left)."))
        }
    }
}

pub fn save_keychain(creds: &JiraCreds) -> Result<()> {
    let payload = serde_json::to_string(creds)?;
    keychain::save_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, &payload)
}

pub fn read_keychain() -> Result<JiraCreds> {
    let raw = keychain::load_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)?;
    Ok(serde_json::from_str(&raw)?)
}

#[derive(Clone)]
pub struct JiraClient {
    http: reqwest::Client,
    creds: JiraCreds,
    auth_header: String,
    my_account_id: Arc<RwLock<Option<String>>>,
}

fn validate_key(key: &str) -> Result<&str> {
    let k = key.trim();
    if k.is_empty()
        || k.len() > 64
        || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("Invalid Jira key/id: {key:?}");
    }
    Ok(k)
}

/// Sort Jira Agile boards so sprint-capable boards (`scrum`, then `simple`) come before `kanban`.
fn sort_sprint_boards(boards: &[Value]) -> Vec<i64> {
    let mut ranked: Vec<(u8, i64)> = boards
        .iter()
        .filter_map(|b| {
            let id = b.get("id").and_then(|v| v.as_i64())?;
            let btype = b.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let prio = match btype {
                "scrum" => 0,
                "simple" => 1,
                "kanban" => 3,
                _ => 2,
            };
            Some((prio, id))
        })
        .collect();
    ranked.sort_by_key(|&(p, _)| p);
    ranked.into_iter().map(|(_, id)| id).collect()
}

impl JiraClient {
    pub fn new(creds: JiraCreds) -> Result<Self> {
        let raw = format!("{}:{}", creds.email, creds.token);
        let auth_header = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw));
        let http = reqwest::Client::builder()
            .user_agent("streamline-jira-mcp/0.1")
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(45))
            .build()?;
        Ok(Self {
            http,
            creds,
            auth_header,
            my_account_id: Arc::new(RwLock::new(None)),
        })
    }

    pub async fn request(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        let url = format!("{}{}", self.creds.base_url, path);
        let mut req = self
            .http
            .request(method.clone(), &url)
            .header("Authorization", &self.auth_header)
            .header("Accept", "application/json");
        if let Some(b) = body {
            req = req.header("Content-Type", "application/json").json(&b);
        }
        let resp = req.send().await.with_context(|| format!("{method} {path} failed"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            if status.as_u16() == 401 {
                let (_, note) = self.creds.expiry_notice();
                bail!(
                    "HTTP 401 on {method} {path}: Jira rejected API token for {}. {note}",
                    self.creds.email
                );
            }
            let snippet: String = text.chars().take(1500).collect();
            bail!("HTTP {} on {method} {path}: {snippet}", status.as_u16());
        }
        if text.trim().is_empty() {
            return Ok(json!({ "ok": true }));
        }
        Ok(serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text })))
    }

    pub async fn myself(&self) -> Result<Value> {
        let v = self.request(Method::GET, "/rest/api/3/myself", None).await?;
        if let Some(id) = v.get("accountId").and_then(|x| x.as_str()) {
            *self.my_account_id.write().await = Some(id.to_string());
        }
        Ok(v)
    }

    pub async fn my_account_id(&self) -> Result<String> {
        if let Some(id) = self.my_account_id.read().await.clone() {
            return Ok(id);
        }
        let me = self.myself().await?;
        me.get("accountId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow!("accountId missing from /myself"))
    }

    pub async fn whoami(&self) -> Result<Value> {
        let me = self.myself().await?;
        let projects = self
            .request(Method::GET, "/rest/api/3/project/search?maxResults=50", None)
            .await
            .ok();
        let boards = self
            .request(Method::GET, "/rest/agile/1.0/board?maxResults=50", None)
            .await
            .ok();
        let (exp_level, exp_msg) = self.creds.expiry_notice();

        let proj_list: Vec<Value> = projects
            .as_ref()
            .and_then(|p| p.get("values"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|p| json!({ "key": p["key"], "name": p["name"], "id": p["id"] }))
                    .collect()
            })
            .unwrap_or_default();

        let board_list: Vec<Value> = boards
            .as_ref()
            .and_then(|b| b.get("values"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|b| json!({ "id": b["id"], "name": b["name"], "type": b["type"] }))
                    .collect()
            })
            .unwrap_or_default();

        Ok(json!({
            "displayName": me["displayName"],
            "emailAddress": me["emailAddress"],
            "accountId": me["accountId"],
            "baseUrl": self.creds.base_url,
            "cloudId": self.creds.cloud_id,
            "tokenExpiry": { "status": exp_level, "message": exp_msg },
            "projects": proj_list,
            "boards": board_list
        }))
    }

    /// Search issues using Jira Cloud's latest `POST /rest/api/3/search/jql` API.
    pub async fn search(
        &self,
        jql: &str,
        max_results: u32,
        next_page_token: Option<&str>,
    ) -> Result<Value> {
        let fields = vec![
            "summary",
            "status",
            "issuetype",
            "priority",
            "assignee",
            "updated",
            "labels",
            "parent",
            DEFAULT_SPRINT_FIELD,
        ];
        let mut body = json!({
            "jql": jql,
            "maxResults": max_results.clamp(1, 100),
            "fields": fields,
        });
        if let Some(tok) = next_page_token {
            if !tok.is_empty() {
                body["nextPageToken"] = json!(tok);
            }
        }
        let raw = self.request(Method::POST, "/rest/api/3/search/jql", Some(body)).await?;
        let issues: Vec<Value> = raw
            .get("issues")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().map(compact_issue_row).collect())
            .unwrap_or_default();

        let npt = raw.get("nextPageToken").and_then(|v| v.as_str());
        let is_last = raw
            .get("isLast")
            .and_then(|v| v.as_bool())
            .unwrap_or(npt.is_none());

        let mut out = json!({
            "count": issues.len(),
            "isLast": is_last,
            "issues": issues,
        });
        if let Some(tok) = npt {
            out["nextPageToken"] = json!(tok);
        }
        Ok(out)
    }

    pub async fn get_issue(
        &self,
        key: &str,
        include_comments: bool,
        include_transitions: bool,
        include_worklogs: bool,
    ) -> Result<Value> {
        let key = validate_key(key)?;
        let raw = self
            .request(Method::GET, &format!("/rest/api/3/issue/{key}"), None)
            .await?;
        let f = &raw["fields"];

        let sprint = extract_sprint(f);
        let subtasks: Vec<Value> = f
            .get("subtasks")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|s| {
                        json!({
                            "key": s["key"],
                            "summary": s.pointer("/fields/summary"),
                            "status": s.pointer("/fields/status/name")
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let links: Vec<Value> = f
            .get("issuelinks")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|l| {
                        if let Some(inward) = l.get("inwardIssue") {
                            Some(json!({
                                "relation": l.pointer("/type/inward"),
                                "key": inward["key"],
                                "summary": inward.pointer("/fields/summary"),
                                "status": inward.pointer("/fields/status/name")
                            }))
                        } else if let Some(outward) = l.get("outwardIssue") {
                            Some(json!({
                                "relation": l.pointer("/type/outward"),
                                "key": outward["key"],
                                "summary": outward.pointer("/fields/summary"),
                                "status": outward.pointer("/fields/status/name")
                            }))
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let issue_key = raw.get("key").and_then(|v| v.as_str()).unwrap_or(key);
        let mut out = json!({
            "key": issue_key,
            "url": format!("{}/browse/{}", self.creds.base_url, issue_key),
            "summary": f["summary"],
            "status": f.pointer("/status/name"),
            "issueType": f.pointer("/issuetype/name"),
            "priority": f.pointer("/priority/name"),
            "assignee": f.get("assignee").and_then(|a| {
                if a.is_null() { None } else {
                    Some(json!({ "displayName": a["displayName"], "accountId": a["accountId"] }))
                }
            }),
            "reporter": f.pointer("/reporter/displayName"),
            "sprint": sprint,
            "labels": f["labels"],
            "parent": f.get("parent").and_then(|p| {
                if p.is_null() { None } else {
                    Some(json!({ "key": p["key"], "summary": p.pointer("/fields/summary") }))
                }
            }),
            "created": f["created"],
            "updated": f["updated"],
            "description": adf_to_markdown(&f["description"]),
        });

        if !subtasks.is_empty() {
            out["subtasks"] = json!(subtasks);
        }
        if !links.is_empty() {
            out["links"] = json!(links);
        }

        let attachments: Vec<Value> = f
            .get("attachment")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|a| {
                        json!({
                            "id": a["id"],
                            "filename": a["filename"],
                            "mimeType": a["mimeType"],
                            "size": a["size"],
                            "created": a["created"],
                            "author": a.pointer("/author/displayName"),
                            "content": a["content"],
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        if !attachments.is_empty() {
            out["attachments"] = json!(attachments);
        }

        if include_comments {
            let total_comments = f.pointer("/comment/total").and_then(|v| v.as_u64()).unwrap_or(0);
            let comments = f
                .pointer("/comment/comments")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .map(|c| {
                            json!({
                                "id": c["id"],
                                "author": c.pointer("/author/displayName"),
                                "created": c["created"],
                                "updated": c["updated"],
                                "body": adf_to_markdown(&c["body"])
                            })
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            out["commentsTotal"] = json!(total_comments.max(comments.len() as u64));
            out["comments"] = json!(comments);
        }

        if include_transitions {
            if let Ok(tr) = self
                .request(Method::GET, &format!("/rest/api/3/issue/{key}/transitions"), None)
                .await
            {
                let list: Vec<Value> = tr
                    .get("transitions")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .map(|t| {
                                json!({
                                    "id": t["id"],
                                    "name": t["name"],
                                    "to": t.pointer("/to/name")
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                out["transitions"] = json!(list);
            }
        }

        if include_worklogs {
            out["worklogs"] = self.list_worklogs(key).await.unwrap_or_else(|_| json!([]));
        }

        Ok(out)
    }

    pub async fn find_active_sprint_id(&self, project_key: &str) -> Result<Option<i64>> {
        let project_key = validate_key(project_key)?;
        let boards = self
            .request(
                Method::GET,
                &format!("/rest/agile/1.0/board?projectKeyOrId={project_key}&maxResults=20"),
                None,
            )
            .await
            .ok();

        if let Some(vals) = boards.as_ref().and_then(|b| b.get("values")).and_then(|v| v.as_array()) {
            for bid in sort_sprint_boards(vals) {
                if let Ok(sp) = self
                    .request(
                        Method::GET,
                        &format!("/rest/agile/1.0/board/{bid}/sprint?state=active"),
                        None,
                    )
                    .await
                {
                    if let Some(sid) = sp.pointer("/values/0/id").and_then(|x| x.as_i64()) {
                        return Ok(Some(sid));
                    }
                }
            }
        }

        // Fallback: JQL search for openSprints() with quoted project key (safe for reserved words)
        let jql = format!("project = \"{project_key}\" AND sprint in openSprints() ORDER BY updated DESC");
        let raw = self
            .request(
                Method::POST,
                "/rest/api/3/search/jql",
                Some(json!({
                    "jql": jql,
                    "maxResults": 5,
                    "fields": [DEFAULT_SPRINT_FIELD]
                })),
            )
            .await?;
        if let Some(issues) = raw.get("issues").and_then(|v| v.as_array()) {
            for issue in issues {
                if let Some(sprints) = issue
                    .pointer(&format!("/fields/{DEFAULT_SPRINT_FIELD}"))
                    .and_then(|v| v.as_array())
                {
                    for s in sprints {
                        if s.get("state")
                            .and_then(|x| x.as_str())
                            .is_some_and(|x| x.eq_ignore_ascii_case("active"))
                        {
                            if let Some(id) = s.get("id").and_then(|x| x.as_i64()) {
                                return Ok(Some(id));
                            }
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    pub async fn resolve_assignee(&self, val: &Value) -> Result<Option<Value>> {
        if val.is_null() {
            return Ok(Some(Value::Null));
        }
        let Some(s) = val.as_str() else {
            bail!("assignee must be 'me', an accountId string, 'unassigned', or null");
        };
        let s = s.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("unassigned") {
            return Ok(Some(Value::Null));
        }
        if s.eq_ignore_ascii_case("me") {
            let id = self.my_account_id().await?;
            return Ok(Some(json!({ "accountId": id })));
        }
        Ok(Some(json!({ "accountId": s })))
    }

    async fn resolve_sprint_value(&self, sp: &Value, project_hint: Option<&str>) -> Result<Value> {
        if sp.is_null() {
            return Ok(Value::Null);
        }
        if let Some(id) = sp.as_i64() {
            if id <= 0 {
                bail!("sprint_id must be a positive integer");
            }
            return Ok(json!(id));
        }
        if let Some(s) = sp.as_str() {
            if s.eq_ignore_ascii_case("active") {
                let proj = project_hint.ok_or_else(|| anyhow!("Cannot resolve sprint_id='active' without project key"))?;
                let sid = self
                    .find_active_sprint_id(proj)
                    .await?
                    .ok_or_else(|| anyhow!("No active sprint found for project {proj}"))?;
                return Ok(json!(sid));
            }
        }
        bail!("sprint_id must be a positive integer, 'active', or null (got {sp})");
    }

    pub async fn create_issue(&self, args: &Value) -> Result<Value> {
        let project = args
            .get("project")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("project is required"))?;
        let project = validate_key(project)?;
        let summary = args
            .get("summary")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("summary is required"))?;
        let issue_type = args
            .get("issue_type")
            .and_then(|v| v.as_str())
            .unwrap_or("Task");
        let desc = args
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or(summary);

        let mut fields = json!({
            "project": { "key": project },
            "summary": summary,
            "issuetype": { "name": issue_type },
            "description": markdown_to_adf(desc),
        });

        let assignee_arg = args.get("assignee").cloned().unwrap_or_else(|| json!("me"));
        if let Some(resolved) = self.resolve_assignee(&assignee_arg).await? {
            fields["assignee"] = resolved;
        }

        if let Some(sp) = args.get("sprint_id") {
            let resolved = self.resolve_sprint_value(sp, Some(project)).await?;
            if !resolved.is_null() {
                fields[DEFAULT_SPRINT_FIELD] = resolved;
            }
        }

        if let Some(labels) = args.get("labels").and_then(|v| v.as_array()) {
            fields["labels"] = json!(labels);
        }
        if let Some(priority) = args.get("priority").and_then(|v| v.as_str()) {
            fields["priority"] = json!({ "name": priority });
        }
        if let Some(parent) = args.get("parent_key").and_then(|v| v.as_str()) {
            fields["parent"] = json!({ "key": validate_key(parent)? });
        }

        let created = self
            .request(Method::POST, "/rest/api/3/issue", Some(json!({ "fields": fields })))
            .await?;
        let key = created
            .get("key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("Jira create response missing key: {created}"))?
            .to_string();

        // Never discard the created issue key if the optional post-create transition fails
        let mut transition_result = Value::Null;
        let mut transition_error = Value::Null;
        if let Some(target_status) = args.get("transition_to").and_then(|v| v.as_str()) {
            if !target_status.trim().is_empty() {
                match self.transition_issue(&key, target_status, None).await {
                    Ok(v) => transition_result = v,
                    Err(e) => transition_error = json!(format!("{e:#}")),
                }
            }
        }

        let mut out = json!({
            "key": key,
            "id": created["id"],
            "url": format!("{}/browse/{}", self.creds.base_url, key),
            "sprintId": fields.get(DEFAULT_SPRINT_FIELD),
            "transition": transition_result
        });
        if !transition_error.is_null() {
            out["transitionError"] = transition_error;
        }
        Ok(out)
    }

    pub async fn edit_issue(&self, args: &Value) -> Result<Value> {
        let key = args
            .get("issue_key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("issue_key is required"))?;
        let key = validate_key(key)?;

        // Derive project key safely even if caller passed a numeric issue ID
        let project_hint: Option<String> = if let Some((p, _)) = key.split_once('-') {
            Some(p.to_string())
        } else if args
            .get("sprint_id")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("active"))
        {
            let info = self
                .request(Method::GET, &format!("/rest/api/3/issue/{key}?fields=project"), None)
                .await?;
            info.pointer("/fields/project/key")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        } else {
            None
        };

        let mut fields = serde_json::Map::new();
        // Apply extra_fields first so explicit structured args always take precedence
        if let Some(extra) = args.get("extra_fields").and_then(|v| v.as_object()) {
            for (k, v) in extra {
                fields.insert(k.clone(), v.clone());
            }
        }
        if let Some(s) = args.get("summary").and_then(|v| v.as_str()) {
            fields.insert("summary".into(), json!(s));
        }
        if let Some(d) = args.get("description").and_then(|v| v.as_str()) {
            fields.insert("description".into(), markdown_to_adf(d));
        }
        if let Some(a) = args.get("assignee") {
            if let Some(resolved) = self.resolve_assignee(a).await? {
                fields.insert("assignee".into(), resolved);
            }
        }
        if let Some(sp) = args.get("sprint_id") {
            let resolved = self.resolve_sprint_value(sp, project_hint.as_deref()).await?;
            fields.insert(DEFAULT_SPRINT_FIELD.into(), resolved);
        }
        if let Some(labels) = args.get("labels").and_then(|v| v.as_array()) {
            fields.insert("labels".into(), json!(labels));
        }
        if let Some(priority) = args.get("priority").and_then(|v| v.as_str()) {
            fields.insert("priority".into(), json!({ "name": priority }));
        }
        if let Some(parent) = args.get("parent_key").and_then(|v| v.as_str()) {
            fields.insert("parent".into(), json!({ "key": validate_key(parent)? }));
        }
        if fields.is_empty() {
            bail!("No fields provided to edit");
        }

        self.request(
            Method::PUT,
            &format!("/rest/api/3/issue/{key}"),
            Some(json!({ "fields": fields })),
        )
        .await?;

        Ok(json!({
            "ok": true,
            "key": key,
            "updatedFields": fields.keys().collect::<Vec<_>>(),
            "url": format!("{}/browse/{}", self.creds.base_url, key)
        }))
    }

    pub async fn comment(&self, key: &str, body_md: &str, comment_id: Option<&str>) -> Result<Value> {
        let key = validate_key(key)?;
        if body_md.trim().is_empty() {
            bail!("Comment body cannot be empty");
        }
        let payload = json!({ "body": markdown_to_adf(body_md) });
        let resp = if let Some(cid) = comment_id.filter(|s| !s.trim().is_empty()) {
            let cid = validate_key(cid)?;
            self.request(
                Method::PUT,
                &format!("/rest/api/3/issue/{key}/comment/{cid}"),
                Some(payload),
            )
            .await?
        } else {
            self.request(
                Method::POST,
                &format!("/rest/api/3/issue/{key}/comment"),
                Some(payload),
            )
            .await?
        };
        Ok(json!({
            "ok": true,
            "key": key,
            "commentId": resp["id"],
            "updated": resp["updated"]
        }))
    }

    pub async fn transition_issue(
        &self,
        key: &str,
        target: &str,
        comment_md: Option<&str>,
    ) -> Result<Value> {
        let key = validate_key(key)?;
        let want = target.trim().to_lowercase();
        if want.is_empty() {
            bail!("Target status or transition ID cannot be empty");
        }

        let tr = self
            .request(Method::GET, &format!("/rest/api/3/issue/{key}/transitions"), None)
            .await?;
        let transitions = tr
            .get("transitions")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        // Deterministic precedence: exact transition ID -> target status name -> transition name
        let matched = transitions
            .iter()
            .find(|t| t.get("id").and_then(|v| v.as_str()).is_some_and(|s| s.to_lowercase() == want))
            .or_else(|| {
                transitions.iter().find(|t| {
                    t.pointer("/to/name")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| s.to_lowercase() == want)
                })
            })
            .or_else(|| {
                transitions.iter().find(|t| {
                    t.get("name")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| s.to_lowercase() == want)
                })
            });

        let Some(chosen) = matched else {
            let available: Vec<String> = transitions
                .iter()
                .map(|t| {
                    format!(
                        "{} (id={}, to={})",
                        t.get("name").and_then(|v| v.as_str()).unwrap_or("?"),
                        t.get("id").and_then(|v| v.as_str()).unwrap_or("?"),
                        t.pointer("/to/name").and_then(|v| v.as_str()).unwrap_or("?"),
                    )
                })
                .collect();
            bail!("No transition matching {target:?} on {key}. Available: {}", available.join(", "));
        };

        let tid = chosen["id"].as_str().unwrap_or("");
        let to_name = chosen.pointer("/to/name").and_then(|v| v.as_str()).unwrap_or(target);

        // Attach comment atomically inside the transition payload so failed transitions
        // never leave orphaned duplicate comments.
        let mut payload = json!({ "transition": { "id": tid } });
        let has_comment = comment_md.is_some_and(|s| !s.trim().is_empty());
        if let Some(c) = comment_md.filter(|s| !s.trim().is_empty()) {
            payload["update"] = json!({
                "comment": [{ "add": { "body": markdown_to_adf(c) } }]
            });
        }

        self.request(
            Method::POST,
            &format!("/rest/api/3/issue/{key}/transitions"),
            Some(payload),
        )
        .await?;

        Ok(json!({
            "ok": true,
            "key": key,
            "transitionId": tid,
            "status": to_name,
            "commentPosted": has_comment
        }))
    }

    pub async fn list_worklogs(&self, key: &str) -> Result<Value> {
        let key = validate_key(key)?;
        let raw = self
            .request(Method::GET, &format!("/rest/api/3/issue/{key}/worklog"), None)
            .await?;
        let items: Vec<Value> = raw
            .get("worklogs")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|w| {
                        json!({
                            "id": w["id"],
                            "author": w.pointer("/author/displayName"),
                            "timeSpent": w["timeSpent"],
                            "timeSpentSeconds": w["timeSpentSeconds"],
                            "started": w["started"],
                            "comment": adf_to_markdown(&w["comment"])
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let total = raw.get("total").and_then(|v| v.as_u64()).unwrap_or(items.len() as u64);
        Ok(json!({ "key": key, "count": items.len(), "total": total, "worklogs": items }))
    }

    pub async fn add_or_edit_worklog(
        &self,
        key: &str,
        time_spent: &str,
        started: Option<&str>,
        comment_md: Option<&str>,
        worklog_id: Option<&str>,
    ) -> Result<Value> {
        let key = validate_key(key)?;
        let mut payload = json!({ "timeSpent": time_spent });
        if let Some(s) = started.filter(|x| !x.trim().is_empty()) {
            payload["started"] = json!(s);
        }
        if let Some(c) = comment_md.filter(|x| !x.trim().is_empty()) {
            payload["comment"] = markdown_to_adf(c);
        }
        let resp = if let Some(wid) = worklog_id.filter(|x| !x.trim().is_empty()) {
            let wid = validate_key(wid)?;
            self.request(
                Method::PUT,
                &format!("/rest/api/3/issue/{key}/worklog/{wid}"),
                Some(payload),
            )
            .await?
        } else {
            self.request(
                Method::POST,
                &format!("/rest/api/3/issue/{key}/worklog"),
                Some(payload),
            )
            .await?
        };
        Ok(json!({
            "ok": true,
            "key": key,
            "worklogId": resp["id"],
            "timeSpent": resp["timeSpent"],
            "started": resp["started"]
        }))
    }

    pub async fn list_sprints(
        &self,
        board_id: Option<i64>,
        project: Option<&str>,
        state: &str,
    ) -> Result<Value> {
        let candidate_boards: Vec<i64> = if let Some(id) = board_id {
            if id <= 0 {
                bail!("board_id must be a positive integer");
            }
            vec![id]
        } else {
            let boards_path = if let Some(p) = project.filter(|s| !s.trim().is_empty()) {
                format!("/rest/agile/1.0/board?projectKeyOrId={}&maxResults=20", validate_key(p)?)
            } else {
                "/rest/agile/1.0/board?maxResults=20".to_string()
            };
            let b = self.request(Method::GET, &boards_path, None).await?;
            let vals = b.get("values").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let ranked = sort_sprint_boards(&vals);
            if ranked.is_empty() {
                bail!("No Jira Agile board found");
            }
            ranked
        };

        let encoded_state: String = url::form_urlencoded::byte_serialize(state.as_bytes()).collect();
        let mut last_err = None;
        for bid in candidate_boards {
            match self
                .request(
                    Method::GET,
                    &format!("/rest/agile/1.0/board/{bid}/sprint?state={encoded_state}&maxResults=50"),
                    None,
                )
                .await
            {
                Ok(raw) => {
                    let sprints: Vec<Value> = raw
                        .get("values")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .map(|s| {
                                    json!({
                                        "id": s["id"],
                                        "name": s["name"],
                                        "state": s["state"],
                                        "startDate": s["startDate"],
                                        "endDate": s["endDate"],
                                        "goal": s["goal"]
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    return Ok(json!({
                        "boardId": bid,
                        "isLast": raw.get("isLast").and_then(|v| v.as_bool()).unwrap_or(true),
                        "sprints": sprints
                    }));
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("No sprint-capable board found")))
    }

    pub async fn manage_sprint(&self, args: &Value) -> Result<Value> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("action is required (create|start|close|move_issues)"))?;

        match action {
            "create" => {
                let board_id = args
                    .get("board_id")
                    .and_then(|v| v.as_i64())
                    .filter(|&id| id > 0)
                    .ok_or_else(|| anyhow!("positive board_id is required for create"))?;
                let name = args
                    .get("name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| anyhow!("name is required for create"))?;
                let mut body = json!({ "originBoardId": board_id, "name": name });
                if let Some(s) = args.get("start_date").and_then(|v| v.as_str()) {
                    body["startDate"] = json!(s);
                }
                if let Some(e) = args.get("end_date").and_then(|v| v.as_str()) {
                    body["endDate"] = json!(e);
                }
                if let Some(g) = args.get("goal").and_then(|v| v.as_str()) {
                    body["goal"] = json!(g);
                }
                self.request(Method::POST, "/rest/agile/1.0/sprint", Some(body)).await
            }
            "start" | "close" => {
                let sprint_id = args
                    .get("sprint_id")
                    .and_then(|v| v.as_i64())
                    .filter(|&id| id > 0)
                    .ok_or_else(|| anyhow!("positive sprint_id is required"))?;
                let target_state = if action == "start" { "active" } else { "closed" };
                let existing = self
                    .request(Method::GET, &format!("/rest/agile/1.0/sprint/{sprint_id}"), None)
                    .await?;
                let mut body = json!({
                    "name": args.get("name").and_then(|v| v.as_str()).or_else(|| existing["name"].as_str()).unwrap_or("Sprint"),
                    "state": target_state
                });
                if let Some(s) = args.get("start_date").or_else(|| existing.get("startDate")).and_then(|v| v.as_str()) {
                    body["startDate"] = json!(s);
                }
                if let Some(e) = args.get("end_date").or_else(|| existing.get("endDate")).and_then(|v| v.as_str()) {
                    body["endDate"] = json!(e);
                }
                self.request(
                    Method::POST,
                    &format!("/rest/agile/1.0/sprint/{sprint_id}"),
                    Some(body),
                )
                .await
            }
            "move_issues" => {
                let sprint_id = args
                    .get("sprint_id")
                    .and_then(|v| v.as_i64())
                    .filter(|&id| id > 0)
                    .ok_or_else(|| anyhow!("positive sprint_id is required"))?;
                let raw_keys = args
                    .get("issue_keys")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| anyhow!("issue_keys array is required"))?;
                let mut issues = Vec::with_capacity(raw_keys.len());
                for item in raw_keys {
                    let s = item.as_str().ok_or_else(|| anyhow!("issue_keys must contain strings"))?;
                    issues.push(validate_key(s)?.to_string());
                }
                if issues.is_empty() {
                    bail!("issue_keys cannot be empty");
                }
                // Jira Agile API caps move_issues at 50 issues per request
                for chunk in issues.chunks(50) {
                    self.request(
                        Method::POST,
                        &format!("/rest/agile/1.0/sprint/{sprint_id}/issue"),
                        Some(json!({ "issues": chunk })),
                    )
                    .await?;
                }
                Ok(json!({ "ok": true, "sprintId": sprint_id, "moved": issues.len() }))
            }
            other => bail!("Unknown manage_sprint action: {other}"),
        }
    }

    /// Upload 1..=10 local files to a Jira issue via multipart `POST /rest/api/3/issue/{key}/attachments`.
    /// Optionally posts a Markdown comment referencing the uploaded attachments.
    pub async fn attach_files(
        &self,
        key: &str,
        paths: &[String],
        filename_override: Option<&str>,
        comment: Option<&str>,
    ) -> Result<Value> {
        let key = validate_key(key)?;
        if paths.is_empty() {
            bail!("file_path or file_paths is required");
        }
        if paths.len() > MAX_ATTACHMENTS_PER_CALL {
            bail!("At most {MAX_ATTACHMENTS_PER_CALL} files may be attached per call");
        }
        if filename_override.is_some() && paths.len() > 1 {
            bail!("filename override can only be used when uploading a single file");
        }

        let url = format!("{}/rest/api/3/issue/{key}/attachments", self.creds.base_url);
        let mut uploaded: Vec<Value> = Vec::new();

        for raw in paths {
            let canon = validate_attachment_path(raw)?;
            let raw_name = filename_override
                .map(str::to_string)
                .or_else(|| canon.file_name().map(|n| n.to_string_lossy().into_owned()))
                .ok_or_else(|| anyhow!("Could not determine filename for {:?}", raw))?;
            let fname = sanitize_filename(&raw_name)?;
            let mime = guess_mime(&fname);

            let bytes = tokio::fs::read(&canon)
                .await
                .with_context(|| format!("Failed reading attachment {:?}", canon))?;
            if bytes.is_empty() {
                bail!("Refusing to upload empty file {:?}", canon);
            }
            if bytes.len() as u64 > MAX_ATTACHMENT_BYTES {
                bail!(
                    "Attachment '{}' exceeds {} MiB limit",
                    fname,
                    MAX_ATTACHMENT_BYTES / (1024 * 1024)
                );
            }

            let part = reqwest::multipart::Part::bytes(bytes)
                .file_name(fname.clone())
                .mime_str(mime)
                .with_context(|| format!("Invalid MIME type '{mime}'"))?;
            let form = reqwest::multipart::Form::new().part("file", part);

            let resp = self
                .http
                .post(&url)
                .header("Authorization", &self.auth_header)
                .header("Accept", "application/json")
                .header("X-Atlassian-Token", "no-check")
                .timeout(std::time::Duration::from_secs(120))
                .multipart(form)
                .send()
                .await
                .with_context(|| format!("POST /rest/api/3/issue/{key}/attachments failed for '{fname}'"))?;

            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                if status.as_u16() == 401 {
                    let (_, note) = self.creds.expiry_notice();
                    bail!(
                        "HTTP 401 uploading '{fname}' to {key}: Jira rejected API token for {}. {note}",
                        self.creds.email
                    );
                }
                let snippet: String = text.chars().take(1200).collect();
                bail!(
                    "HTTP {} uploading '{}' to {}: {}",
                    status.as_u16(),
                    fname,
                    key,
                    snippet
                );
            }

            let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            if let Some(arr) = parsed.as_array() {
                for a in arr {
                    uploaded.push(json!({
                        "id": a["id"],
                        "filename": a["filename"],
                        "mimeType": a["mimeType"],
                        "size": a["size"],
                        "created": a["created"],
                        "content": a["content"],
                        "thumbnail": a["thumbnail"],
                    }));
                }
            } else {
                uploaded.push(json!({ "filename": fname, "raw": parsed }));
            }
        }

        let mut out = json!({
            "issueKey": key,
            "url": format!("{}/browse/{}", self.creds.base_url, key),
            "count": uploaded.len(),
            "uploaded": uploaded,
        });

        if let Some(body) = comment.map(str::trim).filter(|s| !s.is_empty()) {
            let c = self.comment(key, body, None).await?;
            out["comment"] = c;
        }

        Ok(out)
    }
}

fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"))
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(trimmed)
}

fn allowed_attach_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(c) = std::fs::canonicalize(std::env::temp_dir()) {
        roots.push(c);
    }
    for base in ["/tmp", "/private/tmp", "/var/folders", "/private/var/folders"] {
        if let Ok(c) = std::fs::canonicalize(base)
            && !roots.contains(&c)
        {
            roots.push(c);
        }
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        let h = PathBuf::from(&home);
        for sub in [
            "Desktop",
            "Downloads",
            "Pictures",
            "Documents",
            "Git",
            ".cache/pbi-qa",
        ] {
            if let Ok(c) = std::fs::canonicalize(h.join(sub))
                && !roots.contains(&c)
            {
                roots.push(c);
            }
        }
    }
    if let Ok(extra) = std::env::var("JIRA_MCP_ATTACH_ROOTS") {
        for dir in std::env::split_paths(&extra) {
            if let Ok(c) = std::fs::canonicalize(dir)
                && !roots.contains(&c)
            {
                roots.push(c);
            }
        }
    }
    roots
}

fn is_sensitive_path(canon: &std::path::Path) -> bool {
    let blocked_dirs = [
        ".ssh",
        ".aws",
        ".azure",
        ".gnupg",
        ".kube",
        ".dsh",
        ".mcp-auth",
        "keychains",
    ];
    for comp in canon.components() {
        let s = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        if blocked_dirs.contains(&s.as_str()) || s.starts_with(".azure-") {
            return true;
        }
    }
    let full = canon.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    if full.starts_with("/etc/")
        || full.starts_with("/private/etc/")
        || full.starts_with("/system/")
        || full.contains("/.config/jira-mcp/")
    {
        return true;
    }
    if let Some(name) = canon.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase())
        && (name == ".env"
            || name.starts_with(".env.")
            || name.ends_with(".env")
            || name.ends_with(".pem")
            || name.ends_with(".key")
            || name.ends_with(".p12")
            || name.ends_with(".pfx")
            || name.ends_with(".kdbx")
            || name.starts_with("id_rsa")
            || name.starts_with("id_ed25519")
            || name == "auth.json"
            || name == "credentials"
            || name == "credentials.json"
            || name == "secrets.json")
    {
        return true;
    }
    false
}

fn validate_attachment_path(raw: &str) -> Result<PathBuf> {
    let expanded = expand_tilde(raw);
    let canon = std::fs::canonicalize(&expanded)
        .with_context(|| format!("Attachment file not found: {:?}", raw))?;
    let meta = std::fs::metadata(&canon)
        .with_context(|| format!("Cannot stat attachment: {:?}", canon))?;
    if !meta.is_file() {
        bail!("Attachment path is not a regular file: {:?}", raw);
    }
    if meta.len() == 0 {
        bail!("Refusing to upload empty file: {:?}", raw);
    }
    if meta.len() > MAX_ATTACHMENT_BYTES {
        bail!(
            "Attachment {:?} is {} bytes, exceeding {} MiB limit",
            raw,
            meta.len(),
            MAX_ATTACHMENT_BYTES / (1024 * 1024)
        );
    }
    if is_sensitive_path(&canon) {
        bail!("Refusing to upload sensitive/credential file: {:?}", raw);
    }
    let roots = allowed_attach_roots();
    if !roots.iter().any(|r| canon.starts_with(r)) {
        bail!(
            "Refusing attachment outside allowed directories (/tmp, Desktop, Downloads, Pictures, Documents, Git, ~/.cache/pbi-qa; set JIRA_MCP_ATTACH_ROOTS to allow more): {:?}",
            raw
        );
    }
    Ok(canon)
}

fn sanitize_filename(raw: &str) -> Result<String> {
    let base = std::path::Path::new(raw)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '"' | '\\' | '/' | '\r' | '\n'))
        .take(200)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        bail!("Invalid attachment filename: {:?}", raw);
    }
    Ok(trimmed.to_string())
}

fn guess_mime(filename: &str) -> &'static str {
    let ext = filename
        .rsplit('.')
        .next()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "csv" => "text/csv",
        "txt" | "log" | "md" => "text/plain",
        "json" => "application/json",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

fn extract_sprint(fields: &Value) -> Value {
    if let Some(arr) = fields.get(DEFAULT_SPRINT_FIELD).and_then(|v| v.as_array()) {
        let chosen = arr
            .iter()
            .find(|s| s.get("state").and_then(|x| x.as_str()) == Some("active"))
            .or_else(|| arr.last());
        if let Some(s) = chosen {
            return json!({ "id": s["id"], "name": s["name"], "state": s["state"] });
        }
    }
    Value::Null
}

fn compact_issue_row(issue: &Value) -> Value {
    let f = &issue["fields"];
    json!({
        "key": issue["key"],
        "summary": f["summary"],
        "status": f.pointer("/status/name"),
        "type": f.pointer("/issuetype/name"),
        "priority": f.pointer("/priority/name"),
        "assignee": f.pointer("/assignee/displayName"),
        "sprint": extract_sprint(f),
        "parent": f.pointer("/parent/key"),
        "labels": f["labels"],
        "updated": f["updated"]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_filename_strips_header_injection_and_paths() {
        assert_eq!(sanitize_filename("page_1.png").unwrap(), "page_1.png");
        assert_eq!(sanitize_filename("/tmp/sub/shot.png").unwrap(), "shot.png");
        assert_eq!(sanitize_filename("bad\"name\r\nX-Inject: 1.png").unwrap(), "badnameX-Inject: 1.png");
        assert!(sanitize_filename("..").is_err());
        assert!(sanitize_filename("").is_err());
    }

    #[test]
    fn guess_mime_maps_common_types() {
        assert_eq!(guess_mime("shot.PNG"), "image/png");
        assert_eq!(guess_mime("report.pdf"), "application/pdf");
        assert_eq!(guess_mime("book.xlsx"), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
        assert_eq!(guess_mime("unknown.bin"), "application/octet-stream");
    }

    #[test]
    fn validate_attachment_path_allows_tmp_png_and_blocks_secrets() {
        let tmp_png = std::env::temp_dir().join(format!("jira_mcp_test_{}.png", std::process::id()));
        std::fs::write(&tmp_png, b"\x89PNG\r\n\x1a\nfake").unwrap();
        assert!(validate_attachment_path(tmp_png.to_str().unwrap()).is_ok());
        let _ = std::fs::remove_file(&tmp_png);

        let tmp_env = std::env::temp_dir().join(format!("jira_mcp_test_{}.env", std::process::id()));
        std::fs::write(&tmp_env, b"SECRET=1").unwrap();
        assert!(validate_attachment_path(tmp_env.to_str().unwrap()).is_err());
        let _ = std::fs::remove_file(&tmp_env);

        assert!(validate_attachment_path("/etc/passwd").is_err());
    }
}
