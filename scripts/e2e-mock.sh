#!/usr/bin/env bash
# Mock-mode scan of examples/vulnerable-app. No API key and no network call.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
out="${TMPDIR:-/tmp}/twin-scan-e2e"
rm -rf "$out"
mkdir -p "$out"
port="${PORT:-18080}"

cargo test --manifest-path rust/vulnscan/Cargo.toml
cargo build --manifest-path rust/vulnscan/Cargo.toml
export SCANNER_RUST_BIN="$root/rust/vulnscan/target/debug/vulnscan"
go test ./...

CGO_ENABLED=0 go build -o "$out/twin-scan" ./cmd/twin-scan
OUT="$out" python3 - <<PY
import os, zipfile
root = "examples/vulnerable-app"
dest = os.environ["OUT"] + "/demo.zip"
with zipfile.ZipFile(dest, "w") as zf:
    for dirpath, _, files in os.walk(root):
        for name in files:
            path = os.path.join(dirpath, name)
            zf.write(path, os.path.relpath(path, root))
print("zip", dest)
PY

SCANNER_MOCK=1 \
SCANNER_RUST_BIN="$SCANNER_RUST_BIN" \
SCANNER_JOB_DIR="$out/jobs" \
SCANNER_WORK_DIR="$out/work" \
PORT="$port" \
"$out/twin-scan" >"$out/server.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT

for _ in $(seq 1 50); do
  if curl -sf "http://127.0.0.1:$port/health" >/dev/null; then
    break
  fi
  sleep 0.1
done
curl -sf "http://127.0.0.1:$port/health" | tee "$out/health.json"
echo

job=$(curl -sf -F "archive=@$out/demo.zip" "http://127.0.0.1:$port/scan")
echo "$job" | tee "$out/accepted.json"
echo
id=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])' <<<"$job")

status=""
for _ in $(seq 1 50); do
  curl -sf "http://127.0.0.1:$port/jobs/$id" >"$out/job.json"
  status=$(python3 -c 'import json; print(json.load(open("'"$out/job.json"'"))["status"])')
  if [[ "$status" == "completed" || "$status" == "failed" ]]; then
    break
  fi
  sleep 0.2
done

python3 - "$out/job.json" <<'PY'
import json, sys
job = json.load(open(sys.argv[1]))
assert job["status"] == "completed", job["status"]
report = job["report"]
open(sys.argv[1].rsplit("/", 1)[0] + "/report.json", "w").write(json.dumps(report, indent=2))
rules = {f["rule"] for f in report["findings"]}
need = {
    "todo_marker", "long_function", "empty_error_handler", "deep_nesting",
    "sql_injection", "command_injection", "unsafe_deserialization",
    "weak_crypto", "path_traversal", "risky_dependency", "aws_access_key",
}
missing = need - rules
assert not missing, missing
assert report["mock"] is True
assert report["token_totals"]["usage_source"] == "mock"
assert report["token_totals"]["prompt_tokens"] is None
agents = {c["agent"] for c in report["model_calls"]}
assert agents >= {"quality", "vulnerability"}
for call in report["model_calls"]:
    assert call["usage_source"] == "mock"
    assert call["prompt_tokens"] is None
safe = [f for f in report["findings"] if f["file"] == "safe.py" and f["rule"] in {"sql_injection", "hardcoded_secret", "unsafe_deserialization"}]
assert not safe, safe
print("files", report["files_scanned"])
print("timing_ms", report["timing_ms"])
print("counts", report["counts"])
print("token_totals", report["token_totals"])
print("model_calls", [
    {k: c[k] for k in ("agent", "model", "usage_source", "prompt_tokens", "completion_tokens", "total_tokens", "latency_ms")}
    for c in report["model_calls"]
])
print("rules", sorted(rules))
PY

curl -sf "http://127.0.0.1:$port/jobs/$id/report.md" >"$out/report.md"
echo "report json: $out/report.json"
echo "report markdown: $out/report.md"
