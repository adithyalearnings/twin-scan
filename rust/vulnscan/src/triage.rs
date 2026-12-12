//! Ask a GMI model to classify heuristic findings. Mock mode fills the same
//! fields without an HTTP call and does not invent token counts.

use std::time::Instant;

use serde::Deserialize;

use crate::model::{self, ModelCall};
use crate::scan::Finding;

pub struct TriageConfig {
    pub mock: bool,
    pub model: String,
    pub base_url: String,
    pub api_key: String,
    pub timeout: std::time::Duration,
    pub max_tokens: u32,
}

const SYSTEM: &str = "You triage static-analysis security findings. \
Return only JSON with this shape: {\"results\":[{\"id\":\"...\",\"verdict\":\"real|false_positive|unsure\",\"severity\":\"info|low|medium|high|critical\",\"fix\":\"one sentence\"}]}. \
Use only the ids you were given. Do not add findings. verdict must be real, false_positive, or unsure.";

/// Classifies findings in batches. Heuristic rows stay in place; verdict,
/// severity, and fix are updated when the model (or mock mode) returns them.
pub fn triage(findings: &mut [Finding], cfg: &TriageConfig) -> Vec<ModelCall> {
    if findings.is_empty() {
        return Vec::new();
    }
    let mut calls = Vec::new();
    for chunk in findings.chunks_mut(12) {
        if cfg.mock {
            let started = Instant::now();
            for finding in chunk.iter_mut() {
                apply_mock(finding);
            }
            calls.push(model::mock_call(
                &cfg.model,
                started.elapsed().as_millis() as u64,
            ));
            continue;
        }
        if cfg.api_key.trim().is_empty() {
            let mut call = model::mock_call(&cfg.model, 0);
            call.mock = false;
            call.usage_source = "absent".to_string();
            call.error = format!(
                "GMI_MAAS_API_KEY is not set path={}",
                model::chat_path(&cfg.base_url)
            );
            calls.push(call);
            continue;
        }
        let payload = chunk
            .iter()
            .map(|f| {
                serde_json::json!({
                    "id": f.id,
                    "rule": f.rule,
                    "file": f.file,
                    "line": f.line,
                    "heuristic_severity": f.heuristic_severity,
                    "detail": f.detail,
                    "snippet": f.snippet,
                })
            })
            .collect::<Vec<_>>();
        let user = serde_json::to_string(&payload).unwrap_or_else(|_| "[]".to_string());
        let completion = model::complete(
            &cfg.base_url,
            &cfg.api_key,
            &cfg.model,
            SYSTEM,
            &user,
            cfg.timeout,
            cfg.max_tokens,
        );
        if completion.call.error.is_empty() {
            apply_model_json(chunk, &completion.content);
        }
        calls.push(completion.call);
    }
    calls
}

fn apply_mock(finding: &mut Finding) {
    let (verdict, severity, fix) =
        mock_judgement(&finding.rule, &finding.snippet, &finding.heuristic_severity);
    finding.verdict = verdict;
    finding.severity = severity;
    finding.fix = fix;
}

fn mock_judgement(rule: &str, snippet: &str, heuristic: &str) -> (String, String, String) {
    let text = snippet.to_ascii_lowercase();
    if rule == "path_traversal" {
        return (
            "unsure".to_string(),
            "medium".to_string(),
            "Keep the joined path inside a fixed base directory and reject anything that escapes it.".to_string(),
        );
    }
    if rule == "weak_crypto" {
        if text.contains("password")
            || text.contains("passwd")
            || text.contains("secret")
            || text.contains("token")
        {
            return (
                "real".to_string(),
                "high".to_string(),
                "Hash passwords with bcrypt, scrypt, or Argon2, and use crypto/rand for tokens."
                    .to_string(),
            );
        }
        if text.contains("checksum") || text.contains("integrity") || text.contains("etag") {
            return (
                "false_positive".to_string(),
                "info".to_string(),
                "A checksum that does not protect a secret can stay, though SHA-256 is a better default than MD5.".to_string(),
            );
        }
        return (
            "unsure".to_string(),
            "medium".to_string(),
            "Replace MD5 or SHA-1 if this value guards a password, token, or security decision."
                .to_string(),
        );
    }
    ("real".to_string(), heuristic.to_string(), fix_for(rule))
}

fn fix_for(rule: &str) -> String {
    match rule {
        "aws_access_key" | "github_token" | "slack_token" | "private_key" | "hardcoded_secret" => {
            "Remove the credential from the tree, rotate it, and read it from the environment or a secret store."
        }
        "sql_injection" => "Use a parameterized query or a bound placeholder instead of concatenating input into SQL.",
        "command_injection" => "Pass arguments as an array with shell set to false, and avoid building a shell string.",
        "code_injection" => "Do not eval or exec input. Dispatch to a fixed set of operations instead.",
        "unsafe_deserialization" => "Use a safe loader (yaml.safe_load, JSON, or an allow-listed decoder) and reject pickle from untrusted input.",
        "risky_dependency" => "Upgrade or replace the dependency with a maintained release that closes the known issue.",
        _ => "Review the finding and apply the narrowest fix that removes the untrusted data from the sink.",
    }
    .to_string()
}

#[derive(Debug, Deserialize)]
struct TriageResponse {
    results: Vec<TriageRow>,
}

#[derive(Debug, Deserialize)]
struct TriageRow {
    id: String,
    verdict: String,
    severity: String,
    #[serde(default)]
    fix: String,
}

fn apply_model_json(findings: &mut [Finding], content: &str) {
    let Some(raw) = extract_json(content) else {
        return;
    };
    let Ok(parsed) = serde_json::from_str::<TriageResponse>(&raw) else {
        return;
    };
    for row in parsed.results {
        if let Some(finding) = findings.iter_mut().find(|f| f.id == row.id) {
            finding.verdict = normalize_verdict(&row.verdict);
            finding.severity = normalize_severity(&row.severity, &finding.heuristic_severity);
            if !row.fix.trim().is_empty() {
                finding.fix = row.fix.trim().to_string();
            }
        }
    }
}

fn normalize_verdict(v: &str) -> String {
    match v.trim().to_ascii_lowercase().as_str() {
        "real" | "true_positive" | "true" => "real".to_string(),
        "false_positive" | "false" | "fp" => "false_positive".to_string(),
        "unsure" | "uncertain" | "unknown" => "unsure".to_string(),
        _ => "unsure".to_string(),
    }
}

fn normalize_severity(v: &str, fallback: &str) -> String {
    match v.trim().to_ascii_lowercase().as_str() {
        "info" | "low" | "medium" | "high" | "critical" => v.trim().to_ascii_lowercase(),
        _ => fallback.to_string(),
    }
}

fn extract_json(content: &str) -> Option<String> {
    let trimmed = content.trim();
    let stripped = if let Some(rest) = trimmed.strip_prefix("```") {
        let rest = rest.trim_start_matches(|c: char| c.is_ascii_alphabetic());
        rest.trim().trim_end_matches("```").trim()
    } else {
        trimmed
    };
    let start = stripped.find('{')?;
    let end = stripped.rfind('}')?;
    if end < start {
        return None;
    }
    Some(stripped[start..=end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::scan_source;

    fn cfg(mock: bool) -> TriageConfig {
        TriageConfig {
            mock,
            model: "deepseek-ai/DeepSeek-V4-Pro".to_string(),
            base_url: "https://api.gmi-serving.com/v1".to_string(),
            api_key: String::new(),
            timeout: std::time::Duration::from_secs(5),
            max_tokens: 4096,
        }
    }

    #[test]
    fn mock_triage_covers_real_false_positive_and_unsure_without_token_numbers() {
        let src = concat!(
            "def hash_pw(password):\n",
            "    return hashlib.md5(password.encode()).hexdigest()\n",
            "def checksum(data):\n",
            "    return hashlib.md5(data).hexdigest()  # checksum\n",
            "def read_upload(base, name):\n",
            "    return open(os.path.join(base, name))\n",
        );
        let mut findings = scan_source("app.py", src);
        assert!(findings.iter().any(
            |f| f.rule == "weak_crypto" && f.snippet.to_ascii_lowercase().contains("password")
        ));
        assert!(findings.iter().any(
            |f| f.rule == "weak_crypto" && f.snippet.to_ascii_lowercase().contains("checksum")
        ));
        assert!(findings.iter().any(|f| f.rule == "path_traversal"));
        let calls = triage(&mut findings, &cfg(true));
        assert_eq!(calls.len(), 1);
        assert!(calls[0].mock);
        assert_eq!(calls[0].usage_source, "mock");
        assert_eq!(calls[0].prompt_tokens, None);
        assert_eq!(calls[0].completion_tokens, None);
        assert_eq!(calls[0].total_tokens, None);
        let password = findings
            .iter()
            .find(|f| {
                f.rule == "weak_crypto" && f.snippet.to_ascii_lowercase().contains("password")
            })
            .unwrap();
        assert_eq!(password.verdict, "real");
        let checksum = findings
            .iter()
            .find(|f| {
                f.rule == "weak_crypto" && f.snippet.to_ascii_lowercase().contains("checksum")
            })
            .unwrap();
        assert_eq!(checksum.verdict, "false_positive");
        let path = findings
            .iter()
            .find(|f| f.rule == "path_traversal")
            .unwrap();
        assert_eq!(path.verdict, "unsure");
        assert!(!path.fix.is_empty());
    }

    #[test]
    fn missing_key_does_not_invent_usage() {
        let mut findings = scan_source("app.py", "os.system(\"ls \" + name)\n");
        let calls = triage(&mut findings, &cfg(false));
        assert_eq!(calls.len(), 1);
        assert!(!calls[0].mock);
        assert_eq!(calls[0].usage_source, "absent");
        assert_eq!(calls[0].prompt_tokens, None);
        assert!(calls[0].error.contains("GMI_MAAS_API_KEY"));
        assert_eq!(findings[0].verdict, "unreviewed");
    }

    #[test]
    fn model_json_wrapped_in_a_fence_updates_only_known_ids() {
        let mut findings = scan_source("app.py", "eval(user_code)\n");
        let id = findings[0].id.clone();
        let body = format!(
            "```json\n{{\"results\":[{{\"id\":\"{id}\",\"verdict\":\"false_positive\",\"severity\":\"low\",\"fix\":\"Not reachable.\"}},{{\"id\":\"nope\",\"verdict\":\"real\",\"severity\":\"critical\",\"fix\":\"x\"}}]}}\n```"
        );
        apply_model_json(&mut findings, &body);
        assert_eq!(findings[0].verdict, "false_positive");
        assert_eq!(findings[0].severity, "low");
        assert_eq!(findings[0].fix, "Not reachable.");
    }
}
