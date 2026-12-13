//! GMI OpenAI-compatible chat client.
//!
//! The HTTP call goes through curl so the binary stays dependency-light and
//! builds on the Rust toolchain shipped with the image. Token counts are
//! copied from the response body. Missing fields stay null.

use std::fs;
use std::io::Write;
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ModelCall {
    pub agent: String,
    pub model: String,
    pub mock: bool,
    pub usage_source: String,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub total_tokens: Option<i64>,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Usage {
    pub source: String,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub total_tokens: Option<i64>,
}

#[derive(Debug)]
pub struct Completion {
    pub content: String,
    pub call: ModelCall,
}

pub fn complete(
    base_url: &str,
    api_key: &str,
    model: &str,
    system: &str,
    user: &str,
    timeout: Duration,
    max_tokens: u32,
) -> Completion {
    let started = Instant::now();
    let url = chat_url(base_url);
    let path = chat_path(base_url);
    let max_tokens = if max_tokens == 0 { 1024 } else { max_tokens };
    let (status, response_body, transport_error, parsed) =
        request_chat(&url, api_key, model, system, user, timeout, max_tokens);
    let mut error = transport_error;
    if error.is_empty() {
        if parsed.not_json {
            error = not_json_error(status, &response_body, api_key);
        } else if let Some(api_err) = parsed.api_error {
            error = api_err;
        } else if status.is_some_and(|code| code >= 400) {
            error = format!("http {}", status.unwrap_or(0));
        } else if parsed.content.is_empty() && parsed.finish_reason == "length" {
            error = "model returned empty content with finish_reason length; the token budget was used before an answer. reasoning_content is ignored. Raise SCANNER_MAX_TOKENS (default 1024).".to_string();
        }
    }
    if !error.is_empty() {
        error = format!("{} path={path}", scrub_key(&error, api_key));
    }
    Completion {
        content: parsed.content,
        call: ModelCall {
            agent: "vulnerability".to_string(),
            model: model.to_string(),
            mock: false,
            usage_source: parsed.usage.source,
            prompt_tokens: parsed.usage.prompt_tokens,
            completion_tokens: parsed.usage.completion_tokens,
            total_tokens: parsed.usage.total_tokens,
            latency_ms: started.elapsed().as_millis() as u64,
            http_status: status,
            error,
        },
    }
}

/// Trims a trailing slash and appends `/v1` when the root does not already
/// end in `/v1`. An empty value uses the GMI default.
pub fn normalize_base_url(base_url: &str) -> String {
    let mut s = base_url.trim().trim_end_matches('/').to_string();
    if s.is_empty() {
        s = "https://api.gmi-serving.com/v1".to_string();
    }
    if !s.to_ascii_lowercase().ends_with("/v1") {
        s.push_str("/v1");
    }
    s
}

pub fn chat_url(base_url: &str) -> String {
    format!("{}/chat/completions", normalize_base_url(base_url))
}

pub fn chat_path(base_url: &str) -> String {
    request_path(&chat_url(base_url))
}

fn request_chat(
    url: &str,
    api_key: &str,
    model: &str,
    system: &str,
    user: &str,
    timeout: Duration,
    max_tokens: u32,
) -> (Option<u16>, String, String, ParsedBody) {
    let (status, body, transport) =
        post_payload(url, api_key, model, system, user, timeout, max_tokens, true);
    if transport.is_empty() {
        if looks_like_sse(&body) {
            let parsed = parse_sse(&body);
            return (status, body, String::new(), parsed);
        }
        let parsed = parse_chat_body(&body);
        let terminal = status.is_some_and(|code| code == 524 || code >= 500);
        if !parsed.not_json && status.is_none_or(|code| code < 400) {
            return (status, body, String::new(), parsed);
        }
        if terminal {
            return (status, body, String::new(), parsed);
        }
    } else if transport.contains("timed out")
        || transport.contains("Operation timed out")
        || transport.contains("Timeout")
    {
        return (status, body, transport, empty_parsed());
    }
    let (status, body, transport) = post_payload(
        url, api_key, model, system, user, timeout, max_tokens, false,
    );
    if !transport.is_empty() {
        return (status, body, transport, empty_parsed());
    }
    if looks_like_sse(&body) {
        let parsed = parse_sse(&body);
        return (status, body, String::new(), parsed);
    }
    let parsed = parse_chat_body(&body);
    (status, body, String::new(), parsed)
}

fn post_payload(
    url: &str,
    api_key: &str,
    model: &str,
    system: &str,
    user: &str,
    timeout: Duration,
    max_tokens: u32,
    stream: bool,
) -> (Option<u16>, String, String) {
    let mut payload = serde_json::json!({
        "model": model,
        "temperature": 0,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user}
        ]
    });
    if stream {
        payload["stream"] = serde_json::json!(true);
        payload["stream_options"] = serde_json::json!({"include_usage": true});
    }
    match post_json(url, api_key, &payload.to_string(), timeout) {
        Ok(pair) => (pair.0, pair.1, String::new()),
        Err(err) => (None, String::new(), scrub_key(&err, api_key)),
    }
}

fn looks_like_sse(body: &str) -> bool {
    let trimmed = body.trim_start();
    trimmed.starts_with("data:") || body.contains("\ndata:")
}

fn empty_parsed() -> ParsedBody {
    ParsedBody {
        content: String::new(),
        usage: absent(),
        api_error: None,
        finish_reason: String::new(),
        not_json: true,
    }
}

fn parse_sse(body: &str) -> ParsedBody {
    let mut content = String::new();
    let mut finish = String::new();
    let mut api_error = None;
    let mut usage = absent();
    let mut saw = false;
    for line in body.split('\n') {
        let line = line.trim_end_matches('\r');
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data.is_empty() {
            continue;
        }
        if data == "[DONE]" {
            saw = true;
            break;
        }
        let value: Value = match serde_json::from_str(data) {
            Ok(v) => v,
            Err(_) => continue,
        };
        saw = true;
        if let Some(message) = value.pointer("/error/message").and_then(|m| m.as_str()) {
            api_error = Some(message.to_string());
        }
        if let Some(choices) = value.get("choices").and_then(|c| c.as_array()) {
            for choice in choices {
                if let Some(text) = choice.pointer("/delta/content").and_then(|c| c.as_str()) {
                    content.push_str(text);
                }
                if let Some(reason) = choice.get("finish_reason").and_then(|c| c.as_str()) {
                    if !reason.is_empty() {
                        finish = reason.to_string();
                    }
                }
            }
        }
        if let Some(obj) = value.get("usage") {
            let parsed = usage_from_object(obj);
            if parsed.source == "api" {
                usage = parsed;
            }
        }
    }
    if !saw {
        return empty_parsed();
    }
    ParsedBody {
        content,
        usage,
        api_error,
        finish_reason: finish,
        not_json: false,
    }
}

fn request_path(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let Some(i) = rest.find('/') else {
        return "/v1/chat/completions".to_string();
    };
    let path = &rest[i..];
    path.split('?').next().unwrap_or(path).to_string()
}

struct ParsedBody {
    content: String,
    usage: Usage,
    api_error: Option<String>,
    finish_reason: String,
    not_json: bool,
}

fn parse_chat_body(body: &str) -> ParsedBody {
    if body.trim().is_empty() {
        return ParsedBody {
            content: String::new(),
            usage: absent(),
            api_error: None,
            finish_reason: String::new(),
            not_json: false,
        };
    }
    let value: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            return ParsedBody {
                content: String::new(),
                usage: absent(),
                api_error: None,
                finish_reason: String::new(),
                not_json: true,
            };
        }
    };
    let api_error = value
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(|m| m.as_str())
        .map(|s| s.to_string());
    // Only message.content. Null and missing stay empty.
    // reasoning_content is not read.
    let content = match value.pointer("/choices/0/message/content") {
        Some(Value::String(text)) => text.clone(),
        _ => String::new(),
    };
    let finish_reason = value
        .pointer("/choices/0/finish_reason")
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string();
    let usage = match value.get("usage") {
        Some(usage) => usage_from_object(usage),
        None => absent(),
    };
    ParsedBody {
        content,
        usage,
        api_error,
        finish_reason,
        not_json: false,
    }
}

fn not_json_error(status: Option<u16>, body: &str, api_key: &str) -> String {
    let snippet = clip_chars(&scrub_key(body.trim(), api_key), 200);
    match status {
        Some(code) => format!("http {code} response was not json: {snippet}"),
        None => format!("response was not json: {snippet}"),
    }
}

fn clip_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn usage_from_object(usage: &Value) -> Usage {
    let prompt = first_int(usage, &["prompt_tokens", "input_tokens"]);
    let completion = first_int(usage, &["completion_tokens", "output_tokens"]);
    let total = first_int(usage, &["total_tokens"]);
    if prompt.is_none() && completion.is_none() && total.is_none() {
        return absent();
    }
    Usage {
        source: "api".to_string(),
        prompt_tokens: prompt,
        completion_tokens: completion,
        total_tokens: total,
    }
}

fn first_int(obj: &Value, keys: &[&str]) -> Option<i64> {
    for key in keys {
        if let Some(v) = obj.get(*key) {
            if let Some(n) = v.as_i64() {
                return Some(n);
            }
            if let Some(n) = v.as_u64() {
                return Some(n as i64);
            }
            if let Some(n) = v.as_f64() {
                return Some(n as i64);
            }
        }
    }
    None
}

fn absent() -> Usage {
    Usage {
        source: "absent".to_string(),
        prompt_tokens: None,
        completion_tokens: None,
        total_tokens: None,
    }
}

fn scrub_key(msg: &str, key: &str) -> String {
    let replaced = if key.is_empty() {
        msg.to_string()
    } else {
        msg.replace(key, "[redacted]")
    };
    scrub_bearer(&replaced)
}

fn scrub_bearer(msg: &str) -> String {
    let mut result = String::new();
    let mut rest = msg;
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        if let Some(at) = lower.find("bearer ") {
            result.push_str(&rest[..at]);
            result.push_str("Bearer [redacted]");
            let after = &rest[at + "bearer ".len()..];
            let skip = after.find(char::is_whitespace).unwrap_or(after.len());
            rest = &after[skip..];
        } else {
            result.push_str(rest);
            break;
        }
    }
    result
}

/// POST JSON with curl. The API key is written to a mode-0600 config file,
/// not placed on the command line.
pub fn post_json(
    url: &str,
    api_key: &str,
    body: &str,
    timeout: Duration,
) -> Result<(Option<u16>, String), String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("vulnscan-{}-{}", std::process::id(), nanos));
    fs::create_dir_all(&dir).map_err(|err| format!("temp dir: {err}"))?;
    let body_path = dir.join("body.json");
    let cfg_path = dir.join("curl.cfg");
    let cleanup = || {
        let _ = fs::remove_dir_all(&dir);
    };
    {
        let mut file = fs::File::create(&body_path).map_err(|err| {
            cleanup();
            format!("body file: {err}")
        })?;
        file.write_all(body.as_bytes()).map_err(|err| {
            cleanup();
            format!("body file: {err}")
        })?;
    }
    let secs = timeout.as_secs().max(1);
    let cfg = format!(
        "request = \"POST\"\nsilent\nshow-error\nmax-time {secs}\nheader = \"Content-Type: application/json\"\nheader = \"Authorization: Bearer {api_key}\"\nurl = \"{url}\"\ndata-binary = \"@{}\"\nwrite-out = \"\\n%{{http_code}}\"\n",
        body_path.display()
    );
    fs::write(&cfg_path, cfg).map_err(|err| {
        cleanup();
        format!("config file: {err}")
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600));
    }
    let output = Command::new("curl")
        .arg("-N")
        .arg("--config")
        .arg(&cfg_path)
        .output();
    let output = match output {
        Ok(output) => output,
        Err(err) => {
            cleanup();
            return Err(format!("curl: {err}"));
        }
    };
    cleanup();
    if !output.status.success() && output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "curl exited {}: {}",
            output.status.code().unwrap_or(-1),
            stderr.trim()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    split_status(&text)
}

fn split_status(text: &str) -> Result<(Option<u16>, String), String> {
    let Some((body, code)) = text.rsplit_once('\n') else {
        return Ok((None, text.to_string()));
    };
    let code = code.trim();
    if code.len() == 3 && code.chars().all(|c| c.is_ascii_digit()) {
        let status = code.parse::<u16>().ok();
        return Ok((status, body.to_string()));
    }
    Ok((None, text.to_string()))
}

pub fn mock_call(model: &str, latency_ms: u64) -> ModelCall {
    ModelCall {
        agent: "vulnerability".to_string(),
        model: model.to_string(),
        mock: true,
        usage_source: "mock".to_string(),
        prompt_tokens: None,
        completion_tokens: None,
        total_tokens: None,
        latency_ms,
        http_status: None,
        error: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn parses_openai_usage_and_leaves_missing_fields_null() {
        let parsed = parse_chat_body(
            r#"{"choices":[{"message":{"content":"{\"results\":[]}"}}],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}"#,
        );
        assert_eq!(parsed.usage.source, "api");
        assert_eq!(parsed.usage.prompt_tokens, Some(11));
        assert_eq!(parsed.usage.completion_tokens, Some(7));
        assert_eq!(parsed.usage.total_tokens, Some(18));
        assert!(parsed.content.contains("results"));
    }

    #[test]
    fn accepts_input_output_aliases_without_inventing_total() {
        let parsed = parse_chat_body(
            r#"{"choices":[{"message":{"content":"ok"}}],"usage":{"input_tokens":3,"output_tokens":4}}"#,
        );
        assert_eq!(parsed.usage.source, "api");
        assert_eq!(parsed.usage.prompt_tokens, Some(3));
        assert_eq!(parsed.usage.completion_tokens, Some(4));
        assert_eq!(parsed.usage.total_tokens, None);
    }

    #[test]
    fn records_absent_when_usage_is_missing() {
        let parsed = parse_chat_body(r#"{"choices":[{"message":{"content":"hi"}}]}"#);
        assert_eq!(parsed.usage.source, "absent");
        assert_eq!(parsed.usage.prompt_tokens, None);
        assert_eq!(parsed.usage.total_tokens, None);
    }

    #[test]
    fn zero_tokens_from_the_api_stay_zero() {
        let parsed = parse_chat_body(
            r#"{"choices":[{"message":{"content":""}}],"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}"#,
        );
        assert_eq!(parsed.usage.source, "api");
        assert_eq!(parsed.usage.prompt_tokens, Some(0));
    }

    #[test]
    fn http_client_reads_usage_from_a_local_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let header_end;
            loop {
                let n = sock.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
            }
            let header = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let mut length = 0usize;
            for line in header.lines() {
                if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = rest.trim().parse().unwrap_or(0);
                }
            }
            while buf.len() < header_end + length {
                let n = sock.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let body = r#"{"choices":[{"message":{"content":"{\"results\":[]}"}}],"usage":{"prompt_tokens":11,"completion_tokens":4,"total_tokens":15}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes());
        });
        let completion = complete(
            &format!("http://127.0.0.1:{port}/v1"),
            "test-key",
            "deepseek-ai/DeepSeek-V4-Pro",
            "sys",
            "user",
            Duration::from_secs(5),
            4096,
        );
        assert_eq!(completion.call.usage_source, "api", "{:?}", completion.call);
        assert_eq!(completion.call.prompt_tokens, Some(11));
        assert_eq!(completion.call.completion_tokens, Some(4));
        assert_eq!(completion.call.total_tokens, Some(15));
        assert_eq!(completion.call.http_status, Some(200));
        assert!(
            completion.call.error.is_empty(),
            "{}",
            completion.call.error
        );
        assert!(!completion.call.mock);
    }

    #[test]
    fn sse_accumulates_content_ignores_reasoning_and_copies_usage() {
        let body = "\
data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"secret reasoning\"}}]}\n\n\
data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"a\\\":1}\"}}]}\n\n\
data: {\"choices\":[{\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":4,\"total_tokens\":15}}\n\n\
data: [DONE]\n";
        let parsed = parse_sse(body);
        assert!(!parsed.not_json);
        assert_eq!(parsed.content, "{\"a\":1}");
        assert!(!parsed.content.contains("secret"));
        assert_eq!(parsed.finish_reason, "stop");
        assert_eq!(parsed.usage.source, "api");
        assert_eq!(parsed.usage.prompt_tokens, Some(11));
        assert_eq!(parsed.usage.completion_tokens, Some(4));
        assert_eq!(parsed.usage.total_tokens, Some(15));

        let missing =
            parse_sse("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n");
        assert_eq!(missing.usage.source, "absent");
        assert_eq!(missing.usage.prompt_tokens, None);
        assert_eq!(missing.content, "hi");
    }

    #[test]
    fn chat_url_accepts_a_root_with_and_without_v1() {
        assert_eq!(
            chat_url("https://api.gmi-serving.com"),
            "https://api.gmi-serving.com/v1/chat/completions"
        );
        assert_eq!(
            chat_url("https://api.gmi-serving.com/"),
            "https://api.gmi-serving.com/v1/chat/completions"
        );
        assert_eq!(
            chat_url("https://api.gmi-serving.com/v1"),
            "https://api.gmi-serving.com/v1/chat/completions"
        );
        assert_eq!(
            chat_url("https://api.gmi-serving.com/v1/"),
            "https://api.gmi-serving.com/v1/chat/completions"
        );
        assert_eq!(
            chat_url(""),
            "https://api.gmi-serving.com/v1/chat/completions"
        );
        assert_eq!(
            chat_path("https://api.gmi-serving.com"),
            "/v1/chat/completions"
        );
        assert_eq!(
            chat_path("https://api.gmi-serving.com/v1/"),
            "/v1/chat/completions"
        );
    }

    #[test]
    fn empty_content_with_finish_reason_length_is_not_the_reasoning_text() {
        let parsed = parse_chat_body(
            r#"{"choices":[{"message":{"content":"","reasoning_content":"the secret reasoning"},"finish_reason":"length"}],"usage":{"prompt_tokens":85,"completion_tokens":5,"total_tokens":90}}"#,
        );
        assert!(parsed.content.is_empty());
        assert!(!parsed.content.contains("secret reasoning"));
        assert_eq!(parsed.finish_reason, "length");
        assert!(!parsed.not_json);
        assert_eq!(parsed.usage.source, "api");
        assert_eq!(parsed.usage.prompt_tokens, Some(85));
        assert_eq!(parsed.usage.completion_tokens, Some(5));
        assert_eq!(parsed.usage.total_tokens, Some(90));

        let null_content = parse_chat_body(
            r#"{"choices":[{"message":{"content":null,"reasoning_content":"only reasoning"},"finish_reason":"length"}],"usage":{"prompt_tokens":85,"completion_tokens":5,"total_tokens":90}}"#,
        );
        assert!(null_content.content.is_empty());
        assert!(!null_content.content.contains("only reasoning"));
        assert_eq!(null_content.finish_reason, "length");
    }

    #[test]
    fn non_json_error_includes_status_snippet_and_scrubs_the_key() {
        let key = "super-secret-key-value";
        let body = format!("gateway {key} blew up Bearer {key} afterwards");
        let msg = not_json_error(Some(522), &body, key);
        assert!(!msg.contains(key), "{msg}");
        assert!(msg.contains("http 522"));
        assert!(msg.contains("response was not json"));
        assert!(msg.contains("gateway [redacted]"));
        assert!(msg.contains("Bearer [redacted]"));
    }
}
