//! JMESPath (`-q`) querying, dotted property mutation, and CLI text/JSON formatting.

use crate::error::{ErrorCode, FabError, FabResult};
use serde_json::Value;

/// Evaluate a JMESPath expression against a `serde_json::Value`.
pub fn apply_jmespath(value: &Value, query: &str) -> FabResult<Value> {
    let trimmed = query.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok(value.clone());
    }
    let expr = jmespath::compile(trimmed).map_err(|e| {
        FabError::new(
            ErrorCode::InvalidQuery,
            format!("Invalid JMESPath query '{}': {}", trimmed, e),
        )
    })?;
    let data = jmespath::Variable::from_json(&value.to_string()).map_err(|e| {
        FabError::new(
            ErrorCode::InvalidJson,
            format!("Failed converting value for query: {}", e),
        )
    })?;
    let result = expr.search(data).map_err(|e| {
        FabError::new(
            ErrorCode::InvalidQuery,
            format!("Failed evaluating query '{}': {}", trimmed, e),
        )
    })?;
    let out_str = serde_json::to_string(&result).map_err(|e| {
        FabError::new(
            ErrorCode::InvalidJson,
            format!("Failed serializing query result: {}", e),
        )
    })?;
    serde_json::from_str(&out_str).map_err(|e| {
        FabError::new(
            ErrorCode::InvalidJson,
            format!("Failed parsing query result: {}", e),
        )
    })
}

/// Set a nested property on a JSON object using dotted path syntax (`properties.displayName`, `definition.parts[0]...`).
pub fn set_dotted_property(root: &mut Value, path: &str, new_value: Value) -> FabResult<()> {
    let parts: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err(FabError::new(ErrorCode::InvalidQuery, "Property path cannot be empty"));
    }
    let mut cur = root;
    for (idx, part) in parts.iter().enumerate() {
        let is_last = idx + 1 == parts.len();
        if let Some((key, rest)) = part.split_once('[') {
            let index: usize = rest
                .trim_end_matches(']')
                .parse()
                .map_err(|_| FabError::new(ErrorCode::InvalidQuery, format!("Invalid array index in '{}'", part)))?;
            if !key.is_empty() {
                if !cur.is_object() {
                    *cur = serde_json::json!({});
                }
                cur = cur
                    .as_object_mut()
                    .unwrap()
                    .entry(key.to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
            }
            let arr = cur.as_array_mut().ok_or_else(|| {
                FabError::new(ErrorCode::InvalidProperty, format!("'{}' is not an array", key))
            })?;
            if index >= arr.len() {
                return Err(FabError::new(
                    ErrorCode::InvalidProperty,
                    format!("Array index {} out of bounds for '{}'", index, part),
                ));
            }
            if is_last {
                arr[index] = new_value;
                return Ok(());
            }
            cur = &mut arr[index];
        } else {
            if !cur.is_object() {
                *cur = serde_json::json!({});
            }
            let obj = cur.as_object_mut().unwrap();
            if is_last {
                obj.insert((*part).to_string(), new_value);
                return Ok(());
            }
            cur = obj
                .entry((*part).to_string())
                .or_insert_with(|| serde_json::json!({}));
        }
    }
    Ok(())
}

/// Parse `-P k1=v1,k2=v2` or space-separated `k1=v1 k2=v2` parameters into a map.
pub fn parse_kv_params(raw_args: &[String]) -> FabResult<serde_json::Map<String, Value>> {
    let mut map = serde_json::Map::new();
    for chunk in raw_args {
        for pair in split_unquoted_commas(chunk) {
            let p = pair.trim();
            if p.is_empty() {
                continue;
            }
            let (k, v) = p.split_once('=').ok_or_else(|| {
                FabError::new(
                    ErrorCode::InvalidInput,
                    format!("Expected key=value parameter, got '{}'", p),
                )
            })?;
            let key = k.trim().to_string();
            let val_str = v.trim();
            let val = if val_str.eq_ignore_ascii_case("true") {
                Value::Bool(true)
            } else if val_str.eq_ignore_ascii_case("false") {
                Value::Bool(false)
            } else if let Ok(n) = val_str.parse::<i64>() {
                Value::Number(n.into())
            } else if let Ok(vjson) = serde_json::from_str::<Value>(val_str) {
                vjson
            } else {
                Value::String(val_str.trim_matches('"').trim_matches('\'').to_string())
            };
            map.insert(key, val);
        }
    }
    Ok(map)
}

fn split_unquoted_commas(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_quote: Option<char> = None;
    for ch in input.chars() {
        if let Some(q) = in_quote {
            cur.push(ch);
            if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_quote = Some(ch);
                cur.push(ch);
            }
            '{' | '[' => {
                depth += 1;
                cur.push(ch);
            }
            '}' | ']' => {
                depth = (depth - 1).max(0);
                cur.push(ch);
            }
            ',' if depth == 0 => {
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Format tabular rows with aligned columns for clean terminal output.
pub fn format_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }
    let mut lines = Vec::with_capacity(rows.len() + 2);
    let header_line: Vec<String> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| format!("{:width$}", h, width = widths[i]))
        .collect();
    lines.push(header_line.join("   ").trim_end().to_string());
    let sep_line: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    lines.push(sep_line.join("   "));
    for row in rows {
        let cells: Vec<String> = row
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{:width$}", c, width = widths.get(i).copied().unwrap_or(0)))
            .collect();
        lines.push(cells.join("   ").trim_end().to_string());
    }
    lines.join("\n")
}

/// Format a JSON value nicely for text or json mode.
pub fn format_value(value: &Value, json_mode: bool) -> String {
    if json_mode {
        return serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
    }
    match value {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Null => "null".to_string(),
        _ => serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jmespath_and_dotted_set_work() {
        let mut v = serde_json::json!({"displayName": "Old", "properties": {"nested": 1}, "items": [{"id": "a"}, {"id": "b"}]});
        let q = apply_jmespath(&v, "items[*].id").unwrap();
        assert_eq!(q, serde_json::json!(["a", "b"]));

        set_dotted_property(&mut v, "properties.nested", serde_json::json!(42)).unwrap();
        assert_eq!(v["properties"]["nested"], serde_json::json!(42));
    }

    #[test]
    fn kv_params_handles_nested_json_and_types() {
        let m = parse_kv_params(&[
            "capacityName=F64,enableSchemas=true,count=5".to_string(),
            r#"extra={"a":1,"b":2}"#.to_string(),
        ])
        .unwrap();
        assert_eq!(m["capacityName"], "F64");
        assert_eq!(m["enableSchemas"], true);
        assert_eq!(m["count"], 5);
        assert_eq!(m["extra"], serde_json::json!({"a": 1, "b": 2}));
    }
}
