package bridge

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRunParsesJSON(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "fake-vulnscan")
	script := "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"files_scanned\":2,\"files_skipped\":1,\"wall_clock_ms\":5,\"model_calls\":[{\"agent\":\"vulnerability\",\"model\":\"m\",\"mock\":true,\"usage_source\":\"mock\",\"prompt_tokens\":null,\"completion_tokens\":null,\"total_tokens\":null,\"latency_ms\":1}],\"findings\":[{\"id\":\"1\",\"rule\":\"sql_injection\",\"file\":\"a.py\",\"line\":3,\"snippet\":\"q\",\"heuristic_severity\":\"high\",\"detail\":\"d\",\"verdict\":\"real\",\"severity\":\"high\",\"fix\":\"bind\"}],\"error\":null}'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	resp, err := Run(context.Background(), bin, Request{Root: dir, Mock: true})
	if err != nil {
		t.Fatal(err)
	}
	if resp.FilesScanned != 2 || len(resp.Findings) != 1 || resp.Findings[0].Rule != "sql_injection" {
		t.Fatalf("%+v", resp)
	}
	if len(resp.ModelCalls) != 1 || resp.ModelCalls[0].UsageSource != "mock" || resp.ModelCalls[0].PromptTokens != nil {
		t.Fatalf("call %+v", resp.ModelCalls)
	}
}
