//! Pure-Rust SSRF-safe HTML-to-Markdown/text readability extractor CLI & MCP server (`web-fetch`).
//!
//! Replaces Python `trafilatura` (~600ms startup) with a <10ms static binary and native MCP mode.

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use mcp_common::{ToolDef, ToolResult};
use reqwest::Client;
use scraper::{ElementRef, Html, Node, Selector};
use serde::Serialize;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

const MAX_RESPONSE_BYTES: usize = 5 * 1024 * 1024; // 5 MiB cap

#[derive(Parser)]
#[command(name = "web-fetch", version, about = "Pure-Rust HTML-to-Markdown fetcher & MCP server")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,

    /// URL to fetch when invoked directly (e.g. `web-fetch https://example.com`)
    url: Option<String>,

    /// Output format: markdown | text | json
    #[arg(short = 'f', long, default_value = "markdown")]
    format: String,

    /// Maximum output character length
    #[arg(long, default_value_t = 32000)]
    max_chars: usize,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run as a stdio JSON-RPC 2.0 MCP server
    Mcp,
}

#[derive(Debug, Serialize)]
struct ExtractedPage {
    url: String,
    title: String,
    content: String,
    links: Vec<String>,
    truncated: bool,
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0 // 0.0.0.0/8
                || o[0] >= 240 // 240.0.0.0/4 reserved
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(mapped));
            }
            if let Some(compat) = v6.to_ipv4() {
                return is_forbidden_ip(IpAddr::V4(compat));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
                || (s[0] & 0xffc0) == 0xfec0 // Site-local fec0::/10
                || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64 64:ff9b::/96
        }
    }
}

async fn validate_public_url(raw: &str) -> Result<(url::Url, String, Vec<SocketAddr>)> {
    let parsed = url::Url::parse(raw.trim())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("Refusing unsupported URL scheme '{}'", parsed.scheme());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("Refusing URL with embedded credentials");
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    match parsed.host() {
        Some(url::Host::Ipv4(v4)) => {
            let ip = IpAddr::V4(v4);
            if is_forbidden_ip(ip) {
                bail!("Refusing private/loopback IP '{}'", ip);
            }
            let h = v4.to_string();
            Ok((parsed, h, vec![SocketAddr::new(ip, port)]))
        }
        Some(url::Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            if is_forbidden_ip(ip) {
                bail!("Refusing private/loopback IP '{}'", ip);
            }
            let h = v6.to_string();
            Ok((parsed, h, vec![SocketAddr::new(ip, port)]))
        }
        Some(url::Host::Domain(domain)) => {
            let lower = domain.to_ascii_lowercase();
            if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".internal") {
                bail!("Refusing local/internal host '{}'", domain);
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, port)).await?.collect();
            if addrs.is_empty() {
                bail!("Could not resolve host '{}'", domain);
            }
            for addr in &addrs {
                if is_forbidden_ip(addr.ip()) {
                    bail!("Refusing host '{}' resolving to private/loopback IP {}", domain, addr.ip());
                }
            }
            let host_str = domain.to_string();
            Ok((parsed, host_str, addrs))
        }
        None => bail!("URL missing host"),
    }
}

async fn fetch_and_extract(
    raw_url: &str,
    markdown: bool,
    max_chars: usize,
) -> Result<ExtractedPage> {
    let (mut current, mut host, mut pinned_addrs) = validate_public_url(raw_url).await?;

    for _ in 0..5 {
        // Pin DNS resolution to the validated public IPs to eliminate DNS rebinding (TOCTOU)
        let client = Client::builder()
            .user_agent(format!("streamline-web-fetch/{}", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(&host, &pinned_addrs)
            .timeout(Duration::from_secs(20))
            .build()?;

        let mut resp = client.get(current.clone()).send().await?;
        if resp.status().is_redirection() {
            let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) else {
                bail!("HTTP {} redirect without Location header", resp.status().as_u16());
            };
            let next = current.join(loc)?;
            let (next_u, next_h, next_addrs) = validate_public_url(next.as_str()).await?;
            current = next_u;
            host = next_h;
            pinned_addrs = next_addrs;
            continue;
        }
        let status = resp.status().as_u16();
        if status >= 400 {
            bail!("HTTP {} fetching {}", status, current);
        }
        // Stream response incrementally so oversized payloads are aborted before full buffering
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                bail!("Response exceeded 5 MiB safety limit");
            }
            buf.extend_from_slice(&chunk);
        }
        let html_body = String::from_utf8_lossy(&buf).into_owned();
        return Ok(extract_html(&html_body, current.as_str(), markdown, max_chars));
    }

    bail!("Exceeded maximum redirect hops (5) fetching {}", raw_url)
}

fn extract_html(html_str: &str, page_url: &str, markdown: bool, max_chars: usize) -> ExtractedPage {
    let doc = Html::parse_document(html_str);
    let title = Selector::parse("title")
        .ok()
        .and_then(|sel| doc.select(&sel).next())
        .map(|el| el.text().collect::<String>().trim().to_string())
        .unwrap_or_default();

    let base = url::Url::parse(page_url).ok();
    let mut links = Vec::new();
    if let Ok(a_sel) = Selector::parse("a[href]") {
        for a in doc.select(&a_sel).take(100) {
            if let Some(href) = a.value().attr("href") {
                if let Some(ref b) = base {
                    if let Ok(abs) = b.join(href) {
                        if matches!(abs.scheme(), "http" | "https") {
                            let s = abs.to_string();
                            if !links.contains(&s) {
                                links.push(s);
                            }
                        }
                    }
                }
            }
        }
    }

    // Prefer <main>, then <article>, then <body>
    let root_el = ["main", "article", "body"]
        .iter()
        .find_map(|tag| Selector::parse(tag).ok().and_then(|s| doc.select(&s).next()));

    let mut out = String::new();
    if let Some(root) = root_el {
        render_element(root, markdown, &mut out);
    } else {
        out = doc.root_element().text().collect::<Vec<_>>().join(" ");
    }

    // Collapse excessive blank lines
    let mut cleaned = String::new();
    let mut blank_run = 0usize;
    for line in out.lines() {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !cleaned.is_empty() {
                cleaned.push('\n');
            }
        } else {
            blank_run = 0;
            cleaned.push_str(trimmed);
            cleaned.push('\n');
        }
    }

    let truncated = cleaned.chars().count() > max_chars;
    let content: String = if truncated {
        cleaned.chars().take(max_chars).collect()
    } else {
        cleaned
    };

    ExtractedPage {
        url: page_url.to_string(),
        title,
        content: content.trim().to_string(),
        links,
        truncated,
    }
}

fn render_element(el: ElementRef<'_>, markdown: bool, out: &mut String) {
    let tag = el.value().name().to_ascii_lowercase();
    if matches!(
        tag.as_str(),
        "script" | "style" | "noscript" | "svg" | "nav" | "header" | "footer" | "aside" | "iframe"
    ) {
        return;
    }

    if markdown {
        match tag.as_str() {
            "h1" => out.push_str("\n# "),
            "h2" => out.push_str("\n## "),
            "h3" => out.push_str("\n### "),
            "h4" | "h5" | "h6" => out.push_str("\n#### "),
            "li" => out.push_str("\n- "),
            "pre" => out.push_str("\n```\n"),
            "p" | "div" | "section" | "tr" | "br" => out.push('\n'),
            _ => {}
        }
    } else if matches!(
        tag.as_str(),
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "p" | "div" | "li" | "tr" | "br"
    ) {
        out.push('\n');
    }

    for child in el.children() {
        match child.value() {
            Node::Text(t) => {
                let s = t.text.replace('\r', "");
                let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
                if !collapsed.is_empty() {
                    if !out.is_empty() && !out.ends_with([' ', '\n', '#']) {
                        out.push(' ');
                    }
                    out.push_str(&collapsed);
                }
            }
            Node::Element(_) => {
                if let Some(child_el) = ElementRef::wrap(child) {
                    render_element(child_el, markdown, out);
                }
            }
            _ => {}
        }
    }

    if markdown && tag == "pre" {
        out.push_str("\n```\n");
    } else if matches!(tag.as_str(), "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "p") {
        out.push('\n');
    }
}

fn mcp_tools() -> Vec<ToolDef> {
    vec![ToolDef::new(
        "fetch_url",
        "Fetch a public HTTP/HTTPS web page and extract clean Markdown or plain text (SSRF-safe, strips nav/scripts/chrome).",
        json!({
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": {"type": "string"},
                "format": {"type": "string", "enum": ["markdown", "text"], "default": "markdown"},
                "max_chars": {"type": "integer", "default": 24000}
            }
        }),
    )]
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    if matches!(cli.cmd, Some(Cmd::Mcp)) {
        return mcp_common::run_stdio_server("web-fetch", env!("CARGO_PKG_VERSION"), mcp_tools(), |name, args| async move {
            if name != "fetch_url" {
                return ToolResult::error(format!("Unknown tool '{name}'"));
            }
            let Some(u) = args.get("url").and_then(|v| v.as_str()) else {
                return ToolResult::error("Missing required parameter 'url'");
            };
            let md = args.get("format").and_then(|v| v.as_str()) != Some("text");
            let max_chars = args.get("max_chars").and_then(|v| v.as_u64()).unwrap_or(24000) as usize;
            match fetch_and_extract(u, md, max_chars).await {
                Ok(page) => ToolResult::json(&page),
                Err(e) => ToolResult::error(e.to_string()),
            }
        })
        .await;
    }

    let Some(u) = cli.url else {
        bail!("Usage: web-fetch <url> [--format markdown|text|json]  OR  web-fetch mcp");
    };
    let md = !cli.format.eq_ignore_ascii_case("text");
    let page = fetch_and_extract(&u, md, cli.max_chars).await?;
    if cli.format.eq_ignore_ascii_case("json") {
        println!("{}", serde_json::to_string_pretty(&page)?);
    } else {
        if !page.title.is_empty() && md {
            println!("# {}\n", page.title);
        }
        println!("{}", page.content);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_markdown_and_strips_scripts_and_nav() {
        let html = r#"<html><head><title>Test Doc</title><script>alert(1)</script></head>
            <body><nav>Skip me</nav><main><h1>Hello</h1><p>Body text here.</p></main><footer>Bye</footer></body></html>"#;
        let res = extract_html(html, "https://example.com/doc", true, 5000);
        assert_eq!(res.title, "Test Doc");
        assert!(res.content.contains("# Hello"));
        assert!(res.content.contains("Body text here."));
        assert!(!res.content.contains("Skip me"));
        assert!(!res.content.contains("alert(1)"));
    }

    #[test]
    fn blocks_private_and_loopback_ips() {
        assert!(is_forbidden_ip("127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("0.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("169.254.169.254".parse().unwrap()));
        assert!(is_forbidden_ip("10.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("100.64.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("::ffff:169.254.169.254".parse().unwrap()));
        assert!(!is_forbidden_ip("1.1.1.1".parse().unwrap()));
    }
}
