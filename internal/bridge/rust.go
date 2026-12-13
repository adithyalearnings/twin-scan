// Package bridge runs the Rust vulnerability agent as a subprocess.
// JSON goes in on stdin and comes out on stdout. The API key stays in the
// environment, which the child inherits, and is not written into the request.
package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"twin-scan/internal/report"
)

type Request struct {
	Root         string `json:"root"`
	Mock         bool   `json:"mock"`
	Model        string `json:"model"`
	BaseURL      string `json:"base_url"`
	TimeoutSecs  int    `json:"timeout_secs"`
	BudgetSecs   int    `json:"budget_secs"`
	BatchBytes   int    `json:"batch_bytes"`
	MaxTokens    int    `json:"max_tokens"`
	MaxFiles     int    `json:"max_files"`
	MaxFileBytes int64  `json:"max_file_bytes"`
}

type Finding struct {
	ID                string `json:"id"`
	Rule              string `json:"rule"`
	File              string `json:"file"`
	Line              int    `json:"line"`
	Snippet           string `json:"snippet"`
	HeuristicSeverity string `json:"heuristic_severity"`
	Detail            string `json:"detail"`
	Verdict           string `json:"verdict"`
	Severity          string `json:"severity"`
	Fix               string `json:"fix"`
}

type Response struct {
	FilesScanned int                `json:"files_scanned"`
	FilesSkipped int                `json:"files_skipped"`
	WallClockMS  int64              `json:"wall_clock_ms"`
	ModelCalls   []report.ModelCall `json:"model_calls"`
	Findings     []Finding          `json:"findings"`
	Error        *string            `json:"error"`
}

func Run(ctx context.Context, bin string, req Request) (Response, error) {
	if strings.TrimSpace(bin) == "" {
		return Response{}, fmt.Errorf("vulnscan binary is not configured")
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	cmd := exec.CommandContext(ctx, bin)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	out := bytes.TrimSpace(stdout.Bytes())
	if ctx.Err() != nil && len(out) == 0 {
		return Response{}, fmt.Errorf("vulnerability agent timed out")
	}
	if len(out) == 0 {
		msg := clip(stderr.String())
		if runErr != nil {
			return Response{}, fmt.Errorf("vulnerability agent: %v: %s", runErr, msg)
		}
		return Response{}, fmt.Errorf("vulnerability agent returned no JSON: %s", msg)
	}
	var resp Response
	if err := json.Unmarshal(out, &resp); err != nil {
		return Response{}, fmt.Errorf("vulnerability agent JSON: %v: %s", err, clip(stdout.String()))
	}
	if runErr != nil && (resp.Error == nil || *resp.Error == "") {
		msg := clip(stderr.String())
		note := runErr.Error()
		if msg != "" {
			note = note + ": " + msg
		}
		resp.Error = &note
	}
	return resp, nil
}

func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 600 {
		return s[:600]
	}
	return s
}

// Elapsed is a helper for callers that want a wall clock around Run.
func Elapsed(start time.Time) int64 {
	return time.Since(start).Milliseconds()
}
