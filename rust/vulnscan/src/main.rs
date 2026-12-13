//! JSON-in, JSON-out vulnerability scan. The Go agent starts this binary
//! and writes one request object to stdin.

use std::io::{self, Read, Write};
use std::time::Duration;

use serde::Deserialize;
use vulnscan::{scan_tree, triage, Limits, TriageConfig};

#[derive(Debug, Deserialize)]
struct Request {
    root: String,
    #[serde(default)]
    mock: bool,
    #[serde(default)]
    model: String,
    #[serde(default)]
    base_url: String,
    #[serde(default = "default_timeout")]
    timeout_secs: u64,
    #[serde(default = "default_max_files")]
    max_files: usize,
    #[serde(default = "default_max_file_bytes")]
    max_file_bytes: u64,
    #[serde(default = "default_max_tokens")]
    max_tokens: u32,
    #[serde(default = "default_budget")]
    budget_secs: u64,
    #[serde(default = "default_batch_bytes")]
    batch_bytes: usize,
}

fn default_max_tokens() -> u32 {
    1024
}
fn default_budget() -> u64 {
    300
}
fn default_batch_bytes() -> usize {
    24 * 1024
}

fn default_timeout() -> u64 {
    90
}
fn default_max_files() -> usize {
    1500
}
fn default_max_file_bytes() -> u64 {
    512 * 1024
}

fn main() {
    let mut raw = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut raw) {
        fail(&format!("read stdin: {err}"));
    }
    let req: Request = match serde_json::from_str(&raw) {
        Ok(req) => req,
        Err(err) => fail(&format!("invalid request json: {err}")),
    };
    if req.root.is_empty() {
        fail("request.root is required");
    }

    let started = std::time::Instant::now();
    let mut output = scan_tree(
        std::path::Path::new(&req.root),
        &Limits {
            max_files: req.max_files,
            max_file_bytes: req.max_file_bytes,
        },
    );
    let cfg = TriageConfig {
        mock: req.mock || env_flag("SCANNER_MOCK"),
        model: if req.model.is_empty() {
            "deepseek-ai/DeepSeek-V4-Pro".to_string()
        } else {
            req.model
        },
        base_url: if req.base_url.is_empty() {
            "https://api.gmi-serving.com/v1".to_string()
        } else {
            req.base_url
        },
        api_key: std::env::var("GMI_MAAS_API_KEY").unwrap_or_default(),
        timeout: Duration::from_secs(req.timeout_secs.max(1)),
        max_tokens: if req.max_tokens == 0 {
            1024
        } else {
            req.max_tokens
        },
        batch_bytes: if req.batch_bytes == 0 {
            24 * 1024
        } else {
            req.batch_bytes
        },
        deadline: Some(started + Duration::from_secs(req.budget_secs.max(1))),
    };
    let (calls, note) = triage(&mut output.findings, &cfg);
    output.model_calls = calls;
    if let Some(note) = note {
        output.error = Some(match output.error {
            Some(existing) => format!("{existing}; {note}"),
            None => note,
        });
    }
    output.wall_clock_ms = started.elapsed().as_millis() as u64;

    let stdout = io::stdout();
    let mut lock = stdout.lock();
    if let Err(err) = serde_json::to_writer(&mut lock, &output) {
        fail(&format!("write stdout: {err}"));
    }
    let _ = lock.write_all(b"\n");
}

fn env_flag(key: &str) -> bool {
    matches!(
        std::env::var(key)
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn fail(msg: &str) -> ! {
    let body = serde_json::json!({
        "files_scanned": 0,
        "files_skipped": 0,
        "wall_clock_ms": 0,
        "model_calls": [],
        "findings": [],
        "error": msg,
    });
    let _ = writeln!(io::stderr(), "{msg}");
    let _ = serde_json::to_writer(io::stdout(), &body);
    let _ = writeln!(io::stdout());
    std::process::exit(1);
}
