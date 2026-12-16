use serde_json::{Value, json};

const MAX_ADF_DEPTH: usize = 64;

fn valid_link_href(href: &str) -> bool {
    if href.is_empty() || href.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(href) else {
        return false;
    };
    match parsed.scheme() {
        "http" | "https" => parsed.host_str().is_some_and(|h| !h.is_empty()),
        "mailto" => !parsed.path().is_empty(),
        _ => false,
    }
}

/// Find matching closing `)` accounting for balanced parentheses inside URLs (e.g. Wikipedia).
fn find_closing_paren(chars: &[char], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, &ch) in chars.iter().enumerate().skip(start) {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Some(idx);
                }
                depth -= 1;
            }
            '\n' => return None,
            _ => {}
        }
    }
    None
}

/// Parse inline markdown (`**bold**`, `*italic*`, `` `code` ``, `[label](url)`) into ADF text nodes.
fn parse_inline(text: &str) -> Vec<Value> {
    let mut nodes = Vec::new();
    let mut buf = String::new();
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0;

    let flush = |buf: &mut String, nodes: &mut Vec<Value>| {
        if !buf.is_empty() {
            nodes.push(json!({ "type": "text", "text": std::mem::take(buf) }));
        }
    };

    while i < n {
        // Inline code: `...`
        if chars[i] == '`' {
            if let Some(end) = (i + 1..n).find(|&j| chars[j] == '`') {
                if end > i + 1 {
                    flush(&mut buf, &mut nodes);
                    let code: String = chars[i + 1..end].iter().collect();
                    nodes.push(json!({
                        "type": "text",
                        "text": code,
                        "marks": [{ "type": "code" }]
                    }));
                    i = end + 1;
                    continue;
                }
            }
        }

        // Bold: **...**
        if i + 1 < n && chars[i] == '*' && chars[i + 1] == '*' {
            if let Some(end) = (i + 2..n.saturating_sub(1)).find(|&j| chars[j] == '*' && chars[j + 1] == '*') {
                if end > i + 2 {
                    flush(&mut buf, &mut nodes);
                    let bold: String = chars[i + 2..end].iter().collect();
                    nodes.push(json!({
                        "type": "text",
                        "text": bold,
                        "marks": [{ "type": "strong" }]
                    }));
                    i = end + 2;
                    continue;
                }
            }
        }

        // Link: [label](url)
        if chars[i] == '[' {
            if let Some(close_br) = (i + 1..n).find(|&j| chars[j] == ']') {
                if close_br + 1 < n && chars[close_br + 1] == '(' {
                    if let Some(close_paren) = find_closing_paren(&chars, close_br + 2) {
                        let label: String = chars[i + 1..close_br].iter().collect();
                        let href: String = chars[close_br + 2..close_paren].iter().collect();
                        if !label.is_empty() && valid_link_href(&href) {
                            flush(&mut buf, &mut nodes);
                            nodes.push(json!({
                                "type": "text",
                                "text": label,
                                "marks": [{ "type": "link", "attrs": { "href": href } }]
                            }));
                            i = close_paren + 1;
                            continue;
                        }
                    }
                }
            }
        }

        // Italic: *...* — require non-alphanumeric boundary before opening `*` and after closing `*`
        // so math like `2*3 + 4*5` or identifiers like `foo*bar*baz` are not italicized.
        if chars[i] == '*'
            && (i + 1 < n && !chars[i + 1].is_whitespace() && chars[i + 1] != '*')
            && (i == 0 || !chars[i - 1].is_alphanumeric())
        {
            if let Some(end) = (i + 1..n).find(|&j| {
                chars[j] == '*'
                    && !chars[j - 1].is_whitespace()
                    && (j + 1 >= n || !chars[j + 1].is_alphanumeric())
            }) {
                if end > i + 1 {
                    flush(&mut buf, &mut nodes);
                    let em: String = chars[i + 1..end].iter().collect();
                    nodes.push(json!({
                        "type": "text",
                        "text": em,
                        "marks": [{ "type": "em" }]
                    }));
                    i = end + 1;
                    continue;
                }
            }
        }

        buf.push(chars[i]);
        i += 1;
    }

    flush(&mut buf, &mut nodes);
    if nodes.is_empty() {
        nodes.push(json!({ "type": "text", "text": " " }));
    }
    nodes
}

fn is_ordered_item(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let dot = trimmed.find(". ")?;
    if dot > 0 && dot <= 4 && trimmed[..dot].chars().all(|c| c.is_ascii_digit()) {
        Some(&trimmed[dot + 2..])
    } else {
        None
    }
}

fn is_bullet_item(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* "))
}

fn is_rule(trimmed: &str) -> bool {
    trimmed == "---" || trimmed == "***" || trimmed == "___"
}

fn is_heading(trimmed: &str) -> Option<(usize, &str)> {
    let hashes = trimmed.chars().take_while(|&c| c == '#').count();
    if (1..=6).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
        Some((hashes, trimmed[hashes + 1..].trim()))
    } else {
        None
    }
}

/// Convert Markdown text to Atlassian Document Format (ADF v1) JSON.
pub fn markdown_to_adf(md: &str) -> Value {
    let normalized = md.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut blocks: Vec<Value> = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Fenced code block
        if let Some(fence) = trimmed.strip_prefix("```") {
            let lang = fence.split_whitespace().next().unwrap_or("");
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() && !lines[i].trim().starts_with("```") {
                code_lines.push(lines[i]);
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            let code_text = code_lines.join("\n");
            let mut node = json!({
                "type": "codeBlock",
                "content": [{ "type": "text", "text": if code_text.is_empty() { " " } else { &code_text } }]
            });
            if !lang.is_empty() {
                node["attrs"] = json!({ "language": lang });
            }
            blocks.push(node);
            continue;
        }

        // Horizontal rule
        if is_rule(trimmed) {
            blocks.push(json!({ "type": "rule" }));
            i += 1;
            continue;
        }

        // Heading (# .. ######)
        if let Some((lvl, text)) = is_heading(trimmed) {
            blocks.push(json!({
                "type": "heading",
                "attrs": { "level": lvl },
                "content": parse_inline(text)
            }));
            i += 1;
            continue;
        }

        // Blockquote
        if trimmed.starts_with("> ") || trimmed == ">" {
            let mut quote_lines = Vec::new();
            while i < lines.len() {
                let t = lines[i].trim();
                if let Some(rest) = t.strip_prefix("> ") {
                    quote_lines.push(rest);
                } else if t == ">" {
                    quote_lines.push("");
                } else {
                    break;
                }
                i += 1;
            }
            let inner = quote_lines.join(" ").trim().to_string();
            blocks.push(json!({
                "type": "blockquote",
                "content": [{
                    "type": "paragraph",
                    "content": parse_inline(&inner)
                }]
            }));
            continue;
        }

        // Bullet list
        if is_bullet_item(line).is_some() {
            let mut items = Vec::new();
            while i < lines.len() {
                if let Some(rest) = is_bullet_item(lines[i]) {
                    items.push(json!({
                        "type": "listItem",
                        "content": [{
                            "type": "paragraph",
                            "content": parse_inline(rest.trim())
                        }]
                    }));
                    i += 1;
                } else {
                    break;
                }
            }
            blocks.push(json!({ "type": "bulletList", "content": items }));
            continue;
        }

        // Ordered list
        if is_ordered_item(line).is_some() {
            let mut items = Vec::new();
            while i < lines.len() {
                if let Some(rest) = is_ordered_item(lines[i]) {
                    items.push(json!({
                        "type": "listItem",
                        "content": [{
                            "type": "paragraph",
                            "content": parse_inline(rest.trim())
                        }]
                    }));
                    i += 1;
                } else {
                    break;
                }
            }
            blocks.push(json!({ "type": "orderedList", "content": items }));
            continue;
        }

        // Paragraph: collect contiguous normal lines
        let mut para = Vec::new();
        while i < lines.len() {
            let t = lines[i].trim();
            if t.is_empty()
                || t.starts_with("```")
                || t.starts_with("> ")
                || t == ">"
                || is_rule(t)
                || is_heading(t).is_some()
                || is_bullet_item(lines[i]).is_some()
                || is_ordered_item(lines[i]).is_some()
            {
                break;
            }
            para.push(t);
            i += 1;
        }
        if !para.is_empty() {
            let joined = para.join(" ");
            blocks.push(json!({
                "type": "paragraph",
                "content": parse_inline(&joined)
            }));
        }
    }

    if blocks.is_empty() {
        blocks.push(json!({
            "type": "paragraph",
            "content": [{ "type": "text", "text": " " }]
        }));
    }

    json!({
        "type": "doc",
        "version": 1,
        "content": blocks
    })
}

/// Convert Atlassian Document Format (ADF) JSON into compact readable Markdown.
pub fn adf_to_markdown(val: &Value) -> String {
    if let Some(s) = val.as_str() {
        return s.to_string();
    }
    if val.is_null() {
        return String::new();
    }
    let mut out = String::new();
    render_node(val, &mut out, 0, 0);
    out.trim().to_string()
}

fn render_node(node: &Value, out: &mut String, list_depth: usize, depth: usize) {
    if depth > MAX_ADF_DEPTH {
        return;
    }
    let ntype = node.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let children = node.get("content").and_then(|v| v.as_array());

    match ntype {
        "doc" => {
            if let Some(ch) = children {
                for (idx, c) in ch.iter().enumerate() {
                    if idx > 0 {
                        out.push('\n');
                    }
                    render_node(c, out, list_depth, depth + 1);
                }
            }
        }
        "paragraph" => {
            if let Some(ch) = children {
                for c in ch {
                    render_node(c, out, list_depth, depth + 1);
                }
            }
            out.push('\n');
        }
        "heading" => {
            let lvl = node
                .pointer("/attrs/level")
                .and_then(|v| v.as_u64())
                .unwrap_or(2)
                .clamp(1, 6) as usize;
            for _ in 0..lvl {
                out.push('#');
            }
            out.push(' ');
            if let Some(ch) = children {
                for c in ch {
                    render_node(c, out, list_depth, depth + 1);
                }
            }
            out.push('\n');
        }
        "text" => {
            let txt = node.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let marks = node.get("marks").and_then(|v| v.as_array());
            let mut rendered = txt.to_string();
            if let Some(ms) = marks {
                for m in ms {
                    match m.get("type").and_then(|v| v.as_str()).unwrap_or("") {
                        "code" => rendered = format!("`{rendered}`"),
                        "strong" => rendered = format!("**{rendered}**"),
                        "em" => rendered = format!("*{rendered}*"),
                        "strike" => rendered = format!("~~{rendered}~~"),
                        "link" => {
                            if let Some(href) = m.pointer("/attrs/href").and_then(|v| v.as_str()) {
                                rendered = format!("[{rendered}]({href})");
                            }
                        }
                        _ => {}
                    }
                }
            }
            out.push_str(&rendered);
        }
        "hardBreak" => out.push('\n'),
        "rule" => out.push_str("---\n"),
        "codeBlock" => {
            let lang = node
                .pointer("/attrs/language")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            out.push_str("```");
            out.push_str(lang);
            out.push('\n');
            if let Some(ch) = children {
                for c in ch {
                    if let Some(t) = c.get("text").and_then(|v| v.as_str()) {
                        out.push_str(t);
                    }
                }
            }
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str("```\n");
        }
        "blockquote" => {
            let mut inner = String::new();
            if let Some(ch) = children {
                for c in ch {
                    render_node(c, &mut inner, list_depth, depth + 1);
                }
            }
            for line in inner.trim().lines() {
                out.push_str("> ");
                out.push_str(line);
                out.push('\n');
            }
        }
        "bulletList" => {
            if let Some(ch) = children {
                for item in ch {
                    let indent = "  ".repeat(list_depth.min(8));
                    let mut inner = String::new();
                    if let Some(ich) = item.get("content").and_then(|v| v.as_array()) {
                        for c in ich {
                            render_node(c, &mut inner, list_depth + 1, depth + 1);
                        }
                    }
                    out.push_str(&indent);
                    out.push_str("- ");
                    out.push_str(inner.trim());
                    out.push('\n');
                }
            }
        }
        "orderedList" => {
            if let Some(ch) = children {
                for (idx, item) in ch.iter().enumerate() {
                    let indent = "  ".repeat(list_depth.min(8));
                    let mut inner = String::new();
                    if let Some(ich) = item.get("content").and_then(|v| v.as_array()) {
                        for c in ich {
                            render_node(c, &mut inner, list_depth + 1, depth + 1);
                        }
                    }
                    out.push_str(&indent);
                    out.push_str(&format!("{}. ", idx + 1));
                    out.push_str(inner.trim());
                    out.push('\n');
                }
            }
        }
        "mention" => {
            let name = node
                .pointer("/attrs/text")
                .and_then(|v| v.as_str())
                .unwrap_or("@user");
            out.push_str(name);
        }
        "inlineCard" | "blockCard" => {
            if let Some(u) = node.pointer("/attrs/url").and_then(|v| v.as_str()) {
                out.push_str(u);
            }
        }
        "status" => {
            if let Some(t) = node.pointer("/attrs/text").and_then(|v| v.as_str()) {
                out.push('[');
                out.push_str(t);
                out.push(']');
            }
        }
        "table" => {
            if let Some(rows) = children {
                for (r_idx, row) in rows.iter().enumerate() {
                    if let Some(cells) = row.get("content").and_then(|v| v.as_array()) {
                        let vals: Vec<String> = cells
                            .iter()
                            .map(|cell| {
                                let mut s = String::new();
                                if let Some(cch) = cell.get("content").and_then(|v| v.as_array()) {
                                    for c in cch {
                                        render_node(c, &mut s, 0, depth + 1);
                                    }
                                }
                                s.trim().replace('\n', " ")
                            })
                            .collect();
                        out.push_str("| ");
                        out.push_str(&vals.join(" | "));
                        out.push_str(" |\n");
                        if r_idx == 0 {
                            out.push_str("| ");
                            out.push_str(&vec!["---"; vals.len()].join(" | "));
                            out.push_str(" |\n");
                        }
                    }
                }
            }
        }
        _ => {
            if let Some(ch) = children {
                for c in ch {
                    render_node(c, out, list_depth, depth + 1);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_markdown_adf() {
        let md = "## State of play\n\nFixed **bug** in `query.rs` (2*3 + 4*5) with [Wiki](https://en.wikipedia.org/wiki/SQL_(lang)).\n\n- Evidence: PR #42\n- Remaining: none\n\n```sql ignore\nSELECT 1;\n```";
        let adf = markdown_to_adf(md);
        assert_eq!(adf["type"], "doc");
        assert_eq!(adf["version"], 1);
        let back = adf_to_markdown(&adf);
        assert!(back.contains("## State of play"));
        assert!(back.contains("**bug**"));
        assert!(back.contains("2*3 + 4*5"));
        assert!(back.contains("[Wiki](https://en.wikipedia.org/wiki/SQL_(lang))"));
        assert!(back.contains("```sql\nSELECT 1;\n```"));
    }

    #[test]
    fn rejects_invalid_link_urls() {
        let adf = markdown_to_adf("Bad [link](https://) and [space](https://example.com/a b)");
        let s = serde_json::to_string(&adf).unwrap();
        assert!(!s.contains("\"type\":\"link\""));
    }
}
