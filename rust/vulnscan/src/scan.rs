//! Lightweight pattern and call-walker heuristics.
//!
//! Secrets are matched on raw text. Code findings come from a token walk that
//! keeps string literals intact and recognizes dotted calls, so a sink split
//! across lines still matches. Dependency files use a small manifest parser.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_files: usize,
    pub max_file_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub rule: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub heuristic_severity: String,
    pub detail: String,
    /// Filled by triage. Heuristics leave this as "unreviewed".
    pub verdict: String,
    pub severity: String,
    pub fix: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanOutput {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub wall_clock_ms: u64,
    pub model_calls: Vec<crate::model::ModelCall>,
    pub findings: Vec<Finding>,
    pub error: Option<String>,
}

pub fn scan_tree(root: &Path, limits: &Limits) -> ScanOutput {
    let mut findings = Vec::new();
    let mut scanned = 0usize;
    let mut skipped = 0usize;
    let mut error = None;
    if !root.is_dir() {
        return ScanOutput {
            files_scanned: 0,
            files_skipped: 0,
            wall_clock_ms: 0,
            model_calls: Vec::new(),
            findings,
            error: Some(format!("not a directory: {}", root.display())),
        };
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => {
                error = Some(format!("read {}: {err}", dir.display()));
                break;
            }
        };
        let mut children: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };
            if ft.is_symlink() {
                skipped += 1;
                continue;
            }
            if ft.is_dir() {
                if skip_dir(&name) {
                    skipped += 1;
                    continue;
                }
                children.push(path);
                continue;
            }
            if !ft.is_file() {
                skipped += 1;
                continue;
            }
            if scanned >= limits.max_files {
                skipped += 1;
                continue;
            }
            if skip_file(&name) {
                skipped += 1;
                continue;
            }
            let meta = match fs::metadata(&path) {
                Ok(meta) => meta,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };
            if meta.len() > limits.max_file_bytes || meta.len() == 0 {
                skipped += 1;
                continue;
            }
            let bytes = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };
            if bytes.contains(&0) {
                skipped += 1;
                continue;
            }
            let text = String::from_utf8_lossy(&bytes);
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let mut file_findings = scan_source(&rel, &text);
            for finding in &mut file_findings {
                if finding.id.is_empty() {
                    finding.id = format!("{}-{}-{}", finding.rule, rel, finding.line);
                }
            }
            findings.extend(file_findings);
            scanned += 1;
        }
        children.sort();
        stack.extend(children.into_iter().rev());
    }
    findings.sort_by(|a, b| (&a.file, a.line, &a.rule).cmp(&(&b.file, b.line, &b.rule)));
    if findings.len() > 100 {
        findings.truncate(100);
    }
    ScanOutput {
        files_scanned: scanned,
        files_skipped: skipped,
        wall_clock_ms: 0,
        model_calls: Vec::new(),
        findings,
        error,
    }
}

pub fn scan_source(filename: &str, src: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(scan_secrets(filename, src));
    if is_dep_file(filename) {
        out.extend(scan_deps(filename, src));
    }
    if is_code_file(filename) {
        out.extend(scan_code(filename, src));
    }
    let mut kept = Vec::new();
    let mut per_rule = std::collections::HashMap::<String, usize>::new();
    for mut finding in out {
        let n = per_rule.entry(finding.rule.clone()).or_insert(0);
        if *n >= 8 {
            continue;
        }
        *n += 1;
        if finding.verdict.is_empty() {
            finding.verdict = "unreviewed".to_string();
        }
        if finding.severity.is_empty() {
            finding.severity = finding.heuristic_severity.clone();
        }
        if finding.id.is_empty() {
            finding.id = format!("{}-{}-{}", finding.rule, filename, finding.line);
        }
        kept.push(finding);
    }
    kept
}

fn skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | ".hg"
            | ".svn"
            | "node_modules"
            | "vendor"
            | "dist"
            | "build"
            | "target"
            | "__pycache__"
            | ".venv"
            | "venv"
            | "third_party"
            | "coverage"
    )
}

fn skip_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" | "cargo.lock" | "go.sum"
    ) {
        return true;
    }
    const EXTS: &[&str] = &[
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tgz", ".tar",
        ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".wasm", ".class", ".jar", ".bin",
        ".min.js", ".map",
    ];
    EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn is_code_file(filename: &str) -> bool {
    ext(filename).is_some_and(|ext| {
        matches!(
            ext,
            "py" | "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "go" | "java" | "php" | "rb"
                | "rs" | "cs" | "c" | "cc" | "cpp" | "h"
        )
    })
}

fn is_dep_file(filename: &str) -> bool {
    let base = file_base(filename);
    base == "package.json"
        || base == "go.mod"
        || base == "cargo.toml"
        || (base.starts_with("requirements") && base.ends_with(".txt"))
}

fn file_base(filename: &str) -> String {
    filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(filename)
        .to_ascii_lowercase()
}

fn ext(filename: &str) -> Option<&str> {
    let base = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
    let (_, ext) = base.rsplit_once('.')?;
    if ext.is_empty() || ext.len() > 6 {
        return None;
    }
    Some(ext)
}

fn finding(
    rule: &str,
    file: &str,
    line: usize,
    severity: &str,
    detail: impl Into<String>,
    snippet: impl Into<String>,
) -> Finding {
    Finding {
        id: String::new(),
        rule: rule.to_string(),
        file: file.to_string(),
        line,
        snippet: snippet.into(),
        heuristic_severity: severity.to_string(),
        detail: detail.into(),
        verdict: "unreviewed".to_string(),
        severity: severity.to_string(),
        fix: String::new(),
    }
}

fn scan_secrets(filename: &str, src: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let config = is_config_file(filename);
    for (idx, line) in src.lines().enumerate() {
        let line_no = idx + 1;
        if let Some((start, end)) = find_marker(line, b"AKIA", 16, is_key_char) {
            let raw = &line[start..end];
            out.push(finding(
                "aws_access_key",
                filename,
                line_no,
                "critical",
                "Line contains an AWS access key id (AKIA…).",
                redact_span(line, start, end, raw),
            ));
        }
        if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
            out.push(finding(
                "private_key",
                filename,
                line_no,
                "critical",
                "Line contains a PEM private key header.",
                redact_pem(line),
            ));
        }
        if let Some((start, end)) = find_prefixed_token(line, &["ghp_", "github_pat_"], 36) {
            let raw = &line[start..end];
            out.push(finding(
                "github_token",
                filename,
                line_no,
                "critical",
                "Line contains a GitHub personal access token.",
                redact_span(line, start, end, raw),
            ));
        }
        if let Some((start, end)) = find_slack(line) {
            let raw = &line[start..end];
            out.push(finding(
                "slack_token",
                filename,
                line_no,
                "critical",
                "Line contains a Slack token.",
                redact_span(line, start, end, raw),
            ));
        }
        if let Some((value_start, value_end, value)) = find_assignment_secret(line, config) {
            out.push(finding(
                "hardcoded_secret",
                filename,
                line_no,
                "high",
                "Assignment looks like a hardcoded credential.",
                redact_span(line, value_start, value_end, &value),
            ));
        }
    }
    out
}

fn is_config_file(filename: &str) -> bool {
    let base = file_base(filename);
    base.ends_with(".env")
        || base.ends_with(".ini")
        || base.ends_with(".cfg")
        || base.ends_with(".conf")
        || base.ends_with(".yaml")
        || base.ends_with(".yml")
        || base.ends_with(".toml")
        || base.ends_with(".json")
        || base.ends_with(".pem")
}

fn is_key_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

fn find_marker(line: &str, prefix: &[u8], take: usize, pred: fn(u8) -> bool) -> Option<(usize, usize)> {
    let b = line.as_bytes();
    let mut i = 0;
    while i + prefix.len() + take <= b.len() {
        if b[i..].starts_with(prefix) {
            let start = i;
            let mut j = i + prefix.len();
            let mut n = 0;
            while j < b.len() && pred(b[j]) {
                n += 1;
                j += 1;
            }
            if n == take {
                return Some((start, j));
            }
        }
        i += 1;
    }
    None
}

fn find_prefixed_token(line: &str, prefixes: &[&str], min_body: usize) -> Option<(usize, usize)> {
    let b = line.as_bytes();
    for prefix in prefixes {
        let p = prefix.as_bytes();
        let mut i = 0;
        while i + p.len() < b.len() {
            if b[i..].starts_with(p) {
                let start = i;
                let mut j = i + p.len();
                let mut n = 0;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    n += 1;
                    j += 1;
                }
                if n >= min_body {
                    return Some((start, j));
                }
            }
            i += 1;
        }
    }
    None
}

fn find_slack(line: &str) -> Option<(usize, usize)> {
    let b = line.as_bytes();
    let mut i = 0;
    while i + 5 < b.len() {
        if b[i..].starts_with(b"xox")
            && matches!(b.get(i + 3), Some(b'b' | b'p' | b'a' | b'r' | b's'))
            && b.get(i + 4) == Some(&b'-')
        {
            let start = i;
            let mut j = i + 5;
            let mut n = 0;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'-') {
                n += 1;
                j += 1;
            }
            if n >= 10 {
                return Some((start, j));
            }
        }
        i += 1;
    }
    None
}

fn find_assignment_secret(line: &str, allow_unquoted: bool) -> Option<(usize, usize, String)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let is_eq = bytes[i] == b'=';
        let is_colon = bytes[i] == b':' && allow_unquoted;
        if is_eq || is_colon {
            if is_eq && i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                i += 1;
                continue;
            }
            if is_eq && i > 0 && matches!(bytes[i - 1], b'!' | b'<' | b'>') {
                i += 1;
                continue;
            }
            if let Some(ident) = ident_before(line, i) {
                if ident_is_secret(&ident) {
                    if let Some(found) = value_after(line, i, allow_unquoted) {
                        if !is_placeholder(&found.2) {
                            return Some(found);
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn ident_before(line: &str, op: usize) -> Option<String> {
    let bytes = line.as_bytes();
    let mut j = op;
    while j > 0 && bytes[j - 1].is_ascii_whitespace() {
        j -= 1;
    }
    if j > 0 && matches!(bytes[j - 1], b'"' | b'\'' | b'`') {
        j -= 1;
    }
    let end = j;
    while j > 0 && is_ident_byte(bytes[j - 1]) {
        j -= 1;
    }
    if j == end {
        return None;
    }
    Some(line[j..end].to_string())
}

fn ident_is_secret(ident: &str) -> bool {
    let ident = ident.to_ascii_lowercase();
    const KEYS: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "api_key",
        "api_secret",
        "access_key",
        "private_key",
        "client_secret",
        "auth_token",
    ];
    KEYS.iter().any(|key| {
        ident == *key
            || ident.ends_with(&format!("_{key}"))
            || ident.starts_with(&format!("{key}_"))
            || ident.contains(&format!("_{key}_"))
    })
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn value_after(line: &str, from: usize, allow_unquoted: bool) -> Option<(usize, usize, String)> {
    let b = line.as_bytes();
    let mut i = from;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= b.len() || (b[i] != b'=' && b[i] != b':') {
        return None;
    }
    i += 1;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= b.len() {
        return None;
    }
    if b[i] == b'\'' || b[i] == b'"' || b[i] == b'`' {
        let quote = b[i];
        let start = i + 1;
        i = start;
        while i < b.len() && b[i] != quote {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            i += 1;
        }
        if i > b.len() || start > i {
            return None;
        }
        let value = line.get(start..i)?.to_string();
        if value.chars().count() < 8 {
            return None;
        }
        return Some((start, i, value));
    }
    if !allow_unquoted {
        return None;
    }
    let start = i;
    while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'#' | b',' ) {
        i += 1;
    }
    let value = line.get(start..i)?.trim().to_string();
    if value.chars().count() < 8 || value.starts_with('$') || value.contains("process.env") {
        return None;
    }
    Some((start, i, value))
}

fn is_placeholder(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    if v.is_empty() {
        return true;
    }
    const EXACT: &[&str] = &[
        "changeme",
        "example",
        "placeholder",
        "redacted",
        "password",
        "secret",
        "token",
        "todo",
        "dummy",
        "fake",
        "sample",
        "test",
        "none",
        "null",
        "undefined",
        "fixme",
        "your_api_key",
        "your-api-key",
        "your_password",
        "your-password",
    ];
    if EXACT.contains(&v.as_str()) {
        return true;
    }
    const CONTAINS: &[&str] = &[
        "example",
        "changeme",
        "placeholder",
        "your-api",
        "your_api",
        "your-key",
        "your_key",
        "your-password",
        "your_password",
        "redacted",
        "replace-me",
        "replace_me",
        "xxxx",
        "123456",
        "${",
        "{{",
        "<",
    ];
    if CONTAINS.iter().any(|p| v.contains(p)) {
        return true;
    }
    let mut chars = v.chars();
    if let Some(first) = chars.next() {
        if v.chars().all(|c| c == first) {
            return true;
        }
    }
    false
}

fn redact_span(line: &str, start: usize, end: usize, secret: &str) -> String {
    let redacted = redact_secret(secret);
    let mut out = String::new();
    out.push_str(&line[..start]);
    out.push_str(&redacted);
    out.push_str(&line[end..]);
    trim_snippet(&out)
}

fn redact_pem(line: &str) -> String {
    if let Some(pos) = line.find("PRIVATE KEY-----") {
        let header_end = pos + "PRIVATE KEY-----".len();
        let mut out = line[..header_end].to_string();
        if header_end < line.len() {
            out.push_str(" [redacted]");
        }
        return trim_snippet(&out);
    }
    trim_snippet(line)
}

fn redact_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 6 {
        return "[redacted]".to_string();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars.iter().skip(chars.len() - 2).collect();
    format!("{head}…{tail}")
}

fn trim_snippet(s: &str) -> String {
    let t = s.trim();
    if t.chars().count() <= 240 {
        return t.to_string();
    }
    let clipped: String = t.chars().take(240).collect();
    format!("{clipped}…")
}

fn scan_deps(filename: &str, src: &str) -> Vec<Finding> {
    let base = file_base(filename);
    if base == "package.json" {
        return scan_package_json(filename, src);
    }
    if base.starts_with("requirements") && base.ends_with(".txt") {
        return scan_requirements(filename, src);
    }
    if base == "go.mod" {
        return scan_gomod(filename, src);
    }
    Vec::new()
}

fn scan_package_json(filename: &str, src: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let Ok(value) = serde_json::from_str::<serde_json::Value>(src) else {
        return out;
    };
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        let Some(obj) = value.get(section).and_then(|v| v.as_object()) else {
            continue;
        };
        for (name, spec) in obj {
            let spec_str = match spec {
                serde_json::Value::String(s) => s.clone(),
                _ => spec.to_string(),
            };
            if let Some(reason) = risky_npm(name, &spec_str) {
                let line = line_of(src, name).unwrap_or(1);
                out.push(finding(
                    "risky_dependency",
                    filename,
                    line,
                    reason.severity,
                    reason.detail,
                    format!("\"{name}\": \"{spec_str}\""),
                ));
            }
        }
    }
    out
}

struct DepReason {
    severity: &'static str,
    detail: String,
}

fn risky_npm(name: &str, spec: &str) -> Option<DepReason> {
    let n = name.to_ascii_lowercase();
    if n == "node-serialize" {
        return Some(DepReason {
            severity: "critical",
            detail: "node-serialize is an insecure deserializer with published remote code execution.".to_string(),
        });
    }
    if n == "flatmap-stream" {
        return Some(DepReason {
            severity: "critical",
            detail: "flatmap-stream is the package used in the event-stream supply-chain compromise.".to_string(),
        });
    }
    if n == "js-yaml" && version_allows_below(spec, (4, 0, 0)) {
        return Some(DepReason {
            severity: "medium",
            detail: "js-yaml below 4.0.0 defaults to an unsafe schema that can construct arbitrary objects.".to_string(),
        });
    }
    None
}

fn scan_requirements(filename: &str, src: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (idx, raw) in src.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let (name, spec) = split_req(line);
        if name.eq_ignore_ascii_case("PyYAML") && version_allows_below(spec, (5, 4, 0)) {
            out.push(finding(
                "risky_dependency",
                filename,
                idx + 1,
                "medium",
                "PyYAML below 5.4 (or unpinned) may allow yaml.load to construct arbitrary objects.",
                raw.trim(),
            ));
        }
    }
    out
}

fn split_req(line: &str) -> (&str, &str) {
    let line = line.split(';').next().unwrap_or(line).trim();
    let bytes = line.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if matches!(b, b'=' | b'<' | b'>' | b'~' | b'!') {
            return (line[..i].trim(), line[i..].trim());
        }
    }
    (line.trim(), "")
}

fn scan_gomod(filename: &str, src: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        let trim = line.trim();
        if trim.contains("github.com/dgrijalva/jwt-go") && !trim.contains("golang-jwt") {
            out.push(finding(
                "risky_dependency",
                filename,
                idx + 1,
                "high",
                "github.com/dgrijalva/jwt-go is unmaintained and affected by algorithm-confusion issues. Use github.com/golang-jwt/jwt/v5.",
                trim,
            ));
        }
    }
    out
}

/// True when the spec does not force every install onto `threshold` or newer.
fn version_allows_below(spec: &str, threshold: (u64, u64, u64)) -> bool {
    let spec = spec.trim().trim_matches(|c| matches!(c, '"' | '\'' | '^' | '~'));
    if spec.is_empty() || spec == "*" || spec.eq_ignore_ascii_case("latest") {
        return true;
    }
    // A leading range operator after we stripped a single ^ or ~.
    let (op, rest) = split_op(spec);
    let Some(ver) = parse_version(rest) else {
        return true;
    };
    match op {
        "==" | "=" | "" | "~=" => ver < threshold,
        "<" | "<=" => true,
        ">" => ver < threshold,
        ">=" => ver < threshold,
        "!=" => true,
        _ => ver < threshold,
    }
}

fn split_op(spec: &str) -> (&str, &str) {
    for op in ["===", "==", ">=", "<=", "~=", "!=", ">", "<", "="] {
        if let Some(rest) = spec.strip_prefix(op) {
            return (op, rest.trim());
        }
    }
    ("", spec.trim())
}

fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let s = s.trim().trim_start_matches('v');
    let s = s.split(['+', '-']).next().unwrap_or(s);
    if s.is_empty() {
        return None;
    }
    let mut parts = s.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().unwrap_or(0);
    let patch = parts.next().unwrap_or("0").parse().unwrap_or(0);
    Some((major, minor, patch))
}

#[derive(Debug, Clone)]
enum Kind {
    Ident(String),
    Str(String),
    Sym(char),
}

#[derive(Debug, Clone)]
struct Token {
    kind: Kind,
    line: usize,
}

struct Call {
    name: String,
    line: usize,
    args: Vec<Token>,
    token_index: usize,
}

fn scan_code(filename: &str, src: &str) -> Vec<Finding> {
    let extension = ext(filename).unwrap_or("");
    let hash_comments = matches!(extension, "py" | "rb" | "php");
    let slash_comments = !matches!(extension, "py" | "rb");
    let tokens = lex(src, hash_comments, slash_comments);
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if let Some(call) = match_call(&tokens, i) {
            if let Some(found) = classify_call(filename, extension, &tokens, &call, src) {
                out.push(found);
            }
        }
        i += 1;
    }
    out
}

fn classify_call(
    filename: &str,
    extension: &str,
    tokens: &[Token],
    call: &Call,
    src: &str,
) -> Option<Finding> {
    let raw = source_line(src, call.line);
    let snippet = if raw.is_empty() {
        snippet_for(tokens, call)
    } else {
        trim_snippet(&raw)
    };
    if is_sql_sink(&call.name) && sql_interpolated(&call.args) {
        return Some(finding(
            "sql_injection",
            filename,
            call.line,
            "high",
            format!("Call {} builds a SQL string with concatenation or a format placeholder.", call.name),
            snippet,
        ));
    }
    if is_command_sink(&call.name, extension, &call.args) {
        return Some(finding(
            "command_injection",
            filename,
            call.line,
            "high",
            format!("Call {} passes a command string to a shell or process API.", call.name),
            snippet,
        ));
    }
    if is_code_sink(&call.name, extension) {
        return Some(finding(
            "code_injection",
            filename,
            call.line,
            "high",
            format!("Call {} evaluates code from its argument.", call.name),
            snippet,
        ));
    }
    if is_deser_sink(&call.name, &call.args) {
        return Some(finding(
            "unsafe_deserialization",
            filename,
            call.line,
            "high",
            format!("Call {} deserializes data in a way that can construct objects.", call.name),
            snippet,
        ));
    }
    if is_path_sink(&call.name, &call.args) {
        return Some(finding(
            "path_traversal",
            filename,
            call.line,
            "medium",
            format!("Call {} combines a path with a non-literal or a '..' segment.", call.name),
            snippet,
        ));
    }
    if is_weak_crypto(&call.name, &call.args) {
        return Some(finding(
            "weak_crypto",
            filename,
            call.line,
            "medium",
            format!("Call {} uses a hash or cipher that is not suited to protecting secrets.", call.name),
            snippet,
        ));
    }
    if is_insecure_random(&call.name) && nearby_secret(tokens, call.token_index) {
        return Some(finding(
            "weak_crypto",
            filename,
            call.line,
            "medium",
            format!("Call {} is used near a token, password, or secret.", call.name),
            snippet,
        ));
    }
    None
}

fn source_line(src: &str, line: usize) -> String {
    src.lines()
        .nth(line.saturating_sub(1))
        .unwrap_or("")
        .trim()
        .to_string()
}

fn snippet_for(tokens: &[Token], call: &Call) -> String {
    // The walker does not keep original slices. Rebuild a short display from
    // the call name and the first few argument tokens, plus the source line
    // number. Callers that need the raw line pass it via token lines only.
    let _ = tokens;
    let mut parts = vec![format!("{}(", call.name)];
    for (n, tok) in call.args.iter().take(8).enumerate() {
        if n > 0 {
            parts.push(" ".to_string());
        }
        parts.push(match &tok.kind {
            Kind::Ident(s) => s.clone(),
            Kind::Str(s) => format!("\"{}\"", clip(s, 80)),
            Kind::Sym(c) => c.to_string(),
        });
    }
    if call.args.len() > 8 {
        parts.push(" …".to_string());
    }
    parts.push(")".to_string());
    trim_snippet(&parts.concat())
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let head: String = s.chars().take(n).collect();
    format!("{head}…")
}

fn is_sql_sink(name: &str) -> bool {
    let base = name.rsplit('.').next().unwrap_or(name);
    matches!(
        base,
        "execute" | "executemany" | "Query" | "QueryRow" | "QueryContext" | "Exec" | "ExecContext"
    )
}

fn sql_interpolated(args: &[Token]) -> bool {
    let has_sql = args.iter().any(|t| match &t.kind {
        Kind::Str(s) => sql_like(s),
        _ => false,
    });
    if !has_sql {
        return false;
    }
    let formatted = args.iter().any(|t| match &t.kind {
        Kind::Str(s) => has_format_spec(s),
        _ => false,
    });
    formatted || args_have_concat(args)
}

fn sql_like(s: &str) -> bool {
    let u = s.to_ascii_uppercase();
    u.contains("SELECT") || u.contains("INSERT") || u.contains("UPDATE") || u.contains("DELETE")
}

fn has_format_spec(s: &str) -> bool {
    s.contains("%s")
        || s.contains("%d")
        || s.contains("%v")
        || s.contains("%q")
        || s.contains("%f")
        || s.contains("{}")
        || s.contains("${")
        || s.contains('{')
}

fn args_have_concat(args: &[Token]) -> bool {
    paren_depth_any(args, |tok, depth| depth == 0 && matches!(tok.kind, Kind::Sym('+')))
}

fn is_command_sink(name: &str, extension: &str, args: &[Token]) -> bool {
    if name == "os.system" {
        return true;
    }
    if matches!(
        name,
        "subprocess.call"
            | "subprocess.run"
            | "subprocess.Popen"
            | "subprocess.check_output"
            | "subprocess.check_call"
    ) {
        return shell_true(args);
    }
    if name == "execSync" || name.ends_with(".execSync") {
        return true;
    }
    if name == "child_process.exec" || (name.ends_with(".exec") && name.contains("child_process")) {
        return true;
    }
    if matches!(extension, "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs") && name == "exec" {
        return args_have_concat(args) || first_top_level_is_ident(args);
    }
    if matches!(extension, "php") && matches!(name, "system" | "shell_exec" | "passthru" | "popen") {
        return true;
    }
    false
}

fn shell_true(args: &[Token]) -> bool {
    let mut saw = false;
    for tok in args {
        if let Kind::Ident(s) = &tok.kind {
            if s == "shell" {
                saw = true;
            }
            if saw && (s == "True" || s == "true") {
                return true;
            }
        }
    }
    false
}

fn first_top_level_is_ident(args: &[Token]) -> bool {
    let mut depth = 0;
    for tok in args {
        match &tok.kind {
            Kind::Sym('(') => depth += 1,
            Kind::Sym(')') => depth -= 1,
            Kind::Ident(_) if depth == 0 => return true,
            Kind::Str(_) if depth == 0 => return false,
            _ => {}
        }
    }
    false
}

fn is_code_sink(name: &str, extension: &str) -> bool {
    if name == "eval" && matches!(extension, "py" | "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "php" | "rb")
    {
        return true;
    }
    if name == "exec" && extension == "py" {
        return true;
    }
    if name == "Function" && matches!(extension, "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs") {
        return true;
    }
    false
}

fn is_deser_sink(name: &str, args: &[Token]) -> bool {
    match name {
        "pickle.loads" | "pickle.load" | "_pickle.loads" | "_pickle.load" | "marshal.loads"
        | "marshal.load" | "jsonpickle.decode" | "unserialize" | "BinaryFormatter" => true,
        "yaml.load" => !args_have_ident(args, "SafeLoader"),
        other => {
            other.ends_with(".readObject")
                || other.ends_with(".Deserialize")
                || other.ends_with(".unserialize")
        }
    }
}

fn args_have_ident(args: &[Token], want: &str) -> bool {
    args.iter().any(|t| matches!(&t.kind, Kind::Ident(s) if s == want))
}

fn is_path_sink(name: &str, args: &[Token]) -> bool {
    if is_path_join(name) {
        return args.iter().any(|t| matches!(t.kind, Kind::Ident(_)));
    }
    if is_file_open(name) {
        let dotdot = args.iter().any(|t| matches!(&t.kind, Kind::Str(s) if s.contains("..")));
        if dotdot || args_have_concat(args) {
            return true;
        }
        return top_level_idents(args).any(|s| is_userish(s));
    }
    false
}

fn is_path_join(name: &str) -> bool {
    matches!(
        name,
        "path.join" | "path.resolve" | "os.path.join" | "filepath.Join"
    )
}

fn is_file_open(name: &str) -> bool {
    matches!(
        name,
        "open" | "io.open" | "os.Open" | "os.OpenFile" | "os.ReadFile" | "ioutil.ReadFile"
            | "fs.readFile" | "fs.readFileSync" | "sendFile" | "send_file"
    ) || name.ends_with(".sendFile")
        || name.ends_with(".send_file")
        || name.ends_with(".readFile")
        || name.ends_with(".readFileSync")
}

fn is_userish(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    matches!(
        n.as_str(),
        "req" | "request"
            | "params"
            | "query"
            | "filename"
            | "user_path"
            | "user_input"
            | "upload"
            | "untrusted"
            | "user"
    ) || n == "r"
}

fn top_level_idents(args: &[Token]) -> impl Iterator<Item = &str> {
    let mut depth: i32 = 0;
    let mut out = Vec::new();
    for tok in args {
        match &tok.kind {
            Kind::Sym('(') => depth += 1,
            Kind::Sym(')') => depth = depth.saturating_sub(1),
            Kind::Ident(s) if depth == 0 => out.push(s.as_str()),
            _ => {}
        }
    }
    out.into_iter()
}

fn is_weak_crypto(name: &str, args: &[Token]) -> bool {
    if matches!(
        name,
        "hashlib.md5" | "hashlib.sha1" | "md5.New" | "md5.Sum" | "sha1.New" | "sha1.Sum"
    ) {
        return true;
    }
    if name == "crypto.createHash" || name.ends_with(".createHash") {
        return args_have_string(args, &["md5", "sha1", "MD5", "SHA1"]);
    }
    if name == "rc4.NewCipher" || name.ends_with(".NewTripleDESCipher") || name == "des.NewCipher" {
        return true;
    }
    if name == "crypto.createCipheriv" || name.ends_with(".createCipheriv") || name == "crypto.createCipher"
    {
        return args.iter().any(|t| match &t.kind {
            Kind::Str(s) => {
                let l = s.to_ascii_lowercase();
                l.contains("rc4") || l.contains("des") || l.contains("ecb")
            }
            _ => false,
        });
    }
    false
}

fn args_have_string(args: &[Token], want: &[&str]) -> bool {
    args.iter().any(|t| match &t.kind {
        Kind::Str(s) => want.iter().any(|w| s == w),
        _ => false,
    })
}

fn is_insecure_random(name: &str) -> bool {
    matches!(
        name,
        "Math.random" | "random.random" | "rand.Intn" | "rand.Int" | "rand.Float64"
    )
}

fn nearby_secret(tokens: &[Token], idx: usize) -> bool {
    let start = idx.saturating_sub(12);
    let end = (idx + 16).min(tokens.len());
    tokens[start..end].iter().any(|t| match &t.kind {
        Kind::Ident(s) => {
            let l = s.to_ascii_lowercase();
            l.contains("token")
                || l.contains("password")
                || l.contains("secret")
                || l.contains("session")
                || l == "nonce"
                || l == "otp"
        }
        _ => false,
    })
}

fn paren_depth_any(args: &[Token], mut pred: impl FnMut(&Token, i32) -> bool) -> bool {
    let mut depth = 0i32;
    for tok in args {
        if pred(tok, depth) {
            return true;
        }
        match tok.kind {
            Kind::Sym('(') => depth += 1,
            Kind::Sym(')') => depth -= 1,
            _ => {}
        }
    }
    false
}

fn match_call(tokens: &[Token], i: usize) -> Option<Call> {
    if i > 0 && matches!(tokens[i - 1].kind, Kind::Sym('.')) {
        return None;
    }
    let Kind::Ident(_) = &tokens[i].kind else {
        return None;
    };
    let mut parts = Vec::new();
    let mut j = i;
    loop {
        let Kind::Ident(name) = &tokens[j].kind else {
            return None;
        };
        parts.push(name.clone());
        if j + 2 < tokens.len() && matches!(tokens[j + 1].kind, Kind::Sym('.')) {
            if matches!(tokens[j + 2].kind, Kind::Ident(_)) {
                j += 2;
                continue;
            }
        }
        break;
    }
    if j + 1 >= tokens.len() || !matches!(tokens[j + 1].kind, Kind::Sym('(')) {
        return None;
    }
    let args_start = j + 2;
    let mut depth = 1i32;
    let mut k = args_start;
    while k < tokens.len() {
        match tokens[k].kind {
            Kind::Sym('(') => depth += 1,
            Kind::Sym(')') => {
                depth -= 1;
                if depth == 0 {
                    return Some(Call {
                        name: parts.join("."),
                        line: tokens[i].line,
                        args: tokens[args_start..k].to_vec(),
                        token_index: i,
                    });
                }
            }
            _ => {}
        }
        k += 1;
    }
    None
}

fn lex(src: &str, hash_comments: bool, slash_comments: bool) -> Vec<Token> {
    let b = src.as_bytes();
    let mut i = 0;
    let mut line = 1usize;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if hash_comments && c == b'#' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if slash_comments && c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if slash_comments && c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                if b[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        if c == b'\'' || c == b'"' || c == b'`' {
            let quote = c;
            let start_line = line;
            i += 1;
            let mut s = String::new();
            if quote == b'\'' || quote == b'"' {
                // Python triple quotes.
                if i + 1 < b.len() && b[i] == quote && b[i + 1] == quote {
                    i += 2;
                    while i + 2 < b.len() && !(b[i] == quote && b[i + 1] == quote && b[i + 2] == quote) {
                        if b[i] == b'\n' {
                            line += 1;
                        }
                        s.push(b[i] as char);
                        i += 1;
                    }
                    i = (i + 3).min(b.len());
                    out.push(Token {
                        kind: Kind::Str(s),
                        line: start_line,
                    });
                    continue;
                }
            }
            while i < b.len() && b[i] != quote {
                if b[i] == b'\\' && i + 1 < b.len() && quote != b'`' {
                    s.push(b[i + 1] as char);
                    i += 2;
                    continue;
                }
                if b[i] == b'\n' {
                    line += 1;
                    if quote != b'`' && quote != b'\'' && quote != b'"' {
                        break;
                    }
                    // Go raw strings and JS template literals may span lines.
                    // Ordinary quotes usually do not; stop so we don't eat the file.
                    if quote != b'`' {
                        break;
                    }
                }
                s.push(b[i] as char);
                i += 1;
            }
            if i < b.len() && b[i] == quote {
                i += 1;
            }
            out.push(Token {
                kind: Kind::Str(s),
                line: start_line,
            });
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            let start = i;
            i += 1;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') {
                i += 1;
            }
            let ident = src[start..i].to_string();
            out.push(Token {
                kind: Kind::Ident(ident),
                line,
            });
            continue;
        }
        if c.is_ascii_digit() {
            i += 1;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.' || b[i] == b'_') {
                i += 1;
            }
            continue;
        }
        out.push(Token {
            kind: Kind::Sym(c as char),
            line,
        });
        i += 1;
    }
    out
}

fn line_of(src: &str, needle: &str) -> Option<usize> {
    src.lines().position(|l| l.contains(needle)).map(|i| i + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(filename: &str, src: &str) -> Vec<String> {
        scan_source(filename, src)
            .into_iter()
            .map(|f| f.rule)
            .collect()
    }

    fn has(filename: &str, src: &str, rule: &str) -> bool {
        scan_source(filename, src).iter().any(|f| f.rule == rule)
    }

    #[test]
    fn flags_aws_key_and_redacts_the_secret() {
        let findings = scan_source("main.go", "var k = \"AKIAIOSFODNN7EXAMPLE\"\n");
        let f = findings.iter().find(|f| f.rule == "aws_access_key").unwrap();
        assert_eq!(f.line, 1);
        assert_eq!(f.heuristic_severity, "critical");
        assert!(!f.snippet.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(f.snippet.contains("AKIA"));
        assert!(f.snippet.contains('…'));
    }

    #[test]
    fn flags_private_key_header_and_github_token() {
        assert!(has(
            "keys.pem",
            "-----BEGIN RSA PRIVATE KEY-----\nFAKE\n-----END RSA PRIVATE KEY-----\n",
            "private_key"
        ));
        let src = format!("token = \"ghp_{}\"\n", "a".repeat(36));
        let findings = scan_source("secrets.env", &src);
        let f = findings.iter().find(|f| f.rule == "github_token").unwrap();
        assert!(!f.snippet.contains(&"a".repeat(36)));
    }

    #[test]
    fn flags_quoted_password_and_skips_placeholders() {
        assert!(has(
            "app.py",
            "API_PASSWORD = \"correct-horse-battery\"\n",
            "hardcoded_secret"
        ));
        assert!(!has("safe.py", "password = \"changeme\"\n", "hardcoded_secret"));
        assert!(!has(
            "safe.py",
            "api_key = \"your_api_key\"\n",
            "hardcoded_secret"
        ));
        assert!(!has("safe.py", "password = \"secret\"\n", "hardcoded_secret"));
    }

    #[test]
    fn flags_pickle_call_split_across_lines() {
        let src = "def load_session(blob):\n    return pickle.loads(\n        blob\n    )\n";
        assert!(has("app.py", src, "unsafe_deserialization"));
    }

    #[test]
    fn flags_unsafe_yaml_and_ignores_safe_loaders() {
        assert!(has("app.py", "return yaml.load(text)\n", "unsafe_deserialization"));
        assert!(!has("safe.py", "return yaml.safe_load(text)\n", "unsafe_deserialization"));
        assert!(!has(
            "safe.py",
            "return yaml.load(text, Loader=yaml.SafeLoader)\n",
            "unsafe_deserialization"
        ));
    }

    #[test]
    fn flags_sql_concatenation_and_ignores_placeholders() {
        assert!(has(
            "app.py",
            "conn.execute(\"SELECT id FROM users WHERE name = '\" + name + \"'\")\n",
            "sql_injection"
        ));
        assert!(has(
            "main.go",
            "db.Query(fmt.Sprintf(\"SELECT id FROM users WHERE name = '%s'\", name))\n",
            "sql_injection"
        ));
        assert!(has(
            "app.py",
            "cur.execute(f\"SELECT id FROM users WHERE name = '{name}'\")\n",
            "sql_injection"
        ));
        assert!(!has(
            "safe.py",
            "conn.execute(\"SELECT id FROM users WHERE name = ?\", (name,))\n",
            "sql_injection"
        ));
        assert!(!has("app.py", "db.Query(\"SELECT 1\")\n", "sql_injection"));
    }

    #[test]
    fn flags_shell_commands_and_ignores_arg_arrays() {
        assert!(has(
            "app.py",
            "os.system(\"python report.py \" + user)\n",
            "command_injection"
        ));
        assert!(has(
            "app.py",
            "subprocess.run(cmd, shell=True)\n",
            "command_injection"
        ));
        assert!(!has(
            "safe.py",
            "subprocess.run([\"ls\", cmd], check=False)\n",
            "command_injection"
        ));
        assert!(has(
            "server.js",
            "exec(\"ls \" + req.query.dir)\n",
            "command_injection"
        ));
        assert!(!has("server.js", "exec(\"ls\")\n", "command_injection"));
        assert!(!has("lib.js", "pattern.exec(\"a\")\n", "command_injection"));
    }

    #[test]
    fn flags_eval_as_code_injection() {
        assert!(has("server.js", "eval(req.body.code)\n", "code_injection"));
        assert!(has("app.py", "eval(user_code)\n", "code_injection"));
    }

    #[test]
    fn flags_path_joins_and_open_concat_not_literal_open() {
        assert!(has(
            "app.py",
            "open(os.path.join(base, name))\n",
            "path_traversal"
        ));
        assert!(has(
            "server.js",
            "path.join(\"/uploads\", req.query.file)\n",
            "path_traversal"
        ));
        assert!(has(
            "main.go",
            "os.ReadFile(\"/var/data/\" + name)\n",
            "path_traversal"
        ));
        assert!(!has("safe.py", "open(\"README.md\")\n", "path_traversal"));
        assert!(!has(
            "main.go",
            "strings.Join(parts, \",\")\n",
            "path_traversal"
        ));
    }

    #[test]
    fn flags_weak_hashes_and_insecure_random_near_tokens() {
        assert!(has(
            "app.py",
            "return hashlib.md5(password.encode()).hexdigest()\n",
            "weak_crypto"
        ));
        assert!(has(
            "server.js",
            "crypto.createHash(\"md5\").update(password).digest(\"hex\")\n",
            "weak_crypto"
        ));
        assert!(has(
            "main.go",
            "sum := md5.Sum([]byte(password))\n",
            "weak_crypto"
        ));
        assert!(!has(
            "safe.py",
            "return hashlib.sha256(password.encode()).hexdigest()\n",
            "weak_crypto"
        ));
        assert!(has(
            "server.js",
            "const token = Math.random().toString(36)\n",
            "weak_crypto"
        ));
        assert!(!has("ui.js", "const color = Math.random().toString(16)\n", "weak_crypto"));
    }

    #[test]
    fn flags_risky_manifests_and_accepts_fixed_pins() {
        assert!(has(
            "package.json",
            r#"{"dependencies":{"node-serialize":"0.0.4","js-yaml":"3.13.1"}}"#,
            "risky_dependency"
        ));
        let pkg = scan_source(
            "package.json",
            r#"{"dependencies":{"node-serialize":"0.0.4","js-yaml":"3.13.1"}}"#,
        );
        assert!(pkg.iter().any(|f| f.snippet.contains("node-serialize")));
        assert!(pkg.iter().any(|f| f.snippet.contains("js-yaml")));
        assert!(!has(
            "package.json",
            r#"{"dependencies":{"js-yaml":"4.1.0"}}"#,
            "risky_dependency"
        ));
        assert!(has("requirements.txt", "PyYAML==5.1\n", "risky_dependency"));
        assert!(has("requirements.txt", "PyYAML\n", "risky_dependency"));
        assert!(has("requirements.txt", "PyYAML>=5.1\n", "risky_dependency"));
        assert!(!has("requirements.txt", "PyYAML==6.0.1\n", "risky_dependency"));
        assert!(!has("requirements.txt", "PyYAML>=5.4\n", "risky_dependency"));
        assert!(has(
            "go.mod",
            "require github.com/dgrijalva/jwt-go v3.2.0+incompatible\n",
            "risky_dependency"
        ));
        assert!(!has(
            "go.mod",
            "require github.com/golang-jwt/jwt/v5 v5.2.1\n",
            "risky_dependency"
        ));
    }

    #[test]
    fn slack_token_is_critical() {
        assert!(has(
            "cfg.env",
            "SLACK_TOKEN=xoxb-1234567890-abcdefghij\n",
            "slack_token"
        ));
    }

    #[test]
    fn tree_scan_skips_symlinks_and_vendor() {
        let root = std::env::temp_dir().join(format!("vulnscan-tree-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("vendor")).unwrap();
        fs::write(root.join("app.py"), "os.system(\"ls \" + name)\n").unwrap();
        fs::write(root.join("vendor").join("skip.py"), "os.system(\"ls \" + name)\n").unwrap();
        let out = scan_tree(
            &root,
            &Limits {
                max_files: 10,
                max_file_bytes: 100_000,
            },
        );
        assert_eq!(out.files_scanned, 1);
        assert!(out.findings.iter().any(|f| f.rule == "command_injection"));
        assert!(out.findings.iter().all(|f| !f.file.contains("vendor")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rules_helper_sees_multiple() {
        let got = rules(
            "app.py",
            "API_PASSWORD = \"correct-horse-battery\"\nos.system(cmd)\n",
        );
        assert!(got.contains(&"hardcoded_secret".to_string()));
        assert!(got.contains(&"command_injection".to_string()));
    }
}
