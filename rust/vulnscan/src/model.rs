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
) -> Completion {
    let started = Instant::now();
    let url = chat_url(base_url);
    let payload = serde_json::json!({
        "model": model,
        "temperature": 0,
        "max_tokens": 2000,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user}
        ]
    });
    let body = payload.to_string();
    let (status, response_body, transport_error) = match post_json(&url, api_key, &body, timeout) {
        Ok(pair) => (pair.0, pair.1, String::new()),
        Err(err) => (None, String::new(), redact_key(&err, api_key)),
    };
    let parsed = parse_chat_body(&response_body);
    let mut error = transport_error;
    if error.is_empty() {
        if let Some(api_err) = parsed.api_error {
            error = api_err;
        } else if status.is_some_and(|code| code >= 400) {
            error = format!("http {}", status.unwrap_or(0));
        }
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

pub fn chat_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    format!("{trimmed}/chat/completions")
}

struct ParsedBody {
    content: String,
    usage: Usage,
    api_error: Option<String>,
}

fn parse_chat_body(body: &str) -> ParsedBody {
    let value: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            return ParsedBody {
                content: String::new(),
                usage: absent(),
                api_error: if body.trim().is_empty() {
                    None
                } else {
                    Some("response was not json".to_string())
                },
            };
        }
    };
    let api_error = value
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(|m| m.as_str())
        .map(|s| s.to_string());
    let content = value
        .pointer("/choices/0/message/content")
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
    }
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

fn redact_key(msg: &str, key: &str) -> String {
    if key.is_empty() {
        return msg.to_string();
    }
    msg.replace(key, "[redacted]")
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
        );
        assert_eq!(completion.call.usage_source, "api", "{:?}", completion.call);
        assert_eq!(completion.call.prompt_tokens, Some(11));
        assert_eq!(completion.call.completion_tokens, Some(4));
        assert_eq!(completion.call.total_tokens, Some(15));
        assert_eq!(completion.call.http_status, Some(200));
        assert!(completion.call.error.is_empty(), "{}", completion.call.error);
        assert!(!completion.call.mock);
    }
}
