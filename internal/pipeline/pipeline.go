// Package pipeline runs the quality pass and the Rust vulnerability agent,
// then merges one report. Model token fields are copied, never filled in.
package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"twin-scan/internal/bridge"
	"twin-scan/internal/config"
	"twin-scan/internal/model"
	"twin-scan/internal/quality"
	"twin-scan/internal/report"
)

type Input struct {
	JobID   string
	Root    string
	Source  report.Source
	FetchMS int64
	Started time.Time
}

func Run(ctx context.Context, cfg config.Config, in Input) report.Report {
	rep := report.Report{
		JobID:      in.JobID,
		Status:     "completed",
		Mock:       cfg.Mock,
		StartedAt:  in.Started.UTC().Format(time.RFC3339),
		Source:     in.Source,
		Findings:   []report.Finding{},
		ModelCalls: []report.ModelCall{},
		Notes: []string{
			"Token counts are taken from each model response. Mock and missing responses leave the counts null.",
			"timing_ms is integer milliseconds. A value of 0 means that step finished in under one millisecond.",
			"Job state lives in this sandbox process. Deleting the sandbox drops the report.",
		},
	}
	var (
		qRes   quality.Result
		qErr   error
		qCalls []report.ModelCall
		qFound []report.Finding
		qDur   time.Duration
		vResp  bridge.Response
		vErr   error
		vDur   time.Duration
	)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		start := time.Now()
		qRes, qErr = quality.ScanTree(in.Root, cfg.MaxFiles, cfg.MaxFileBytes)
		qFound, qCalls = reviewQuality(ctx, cfg, qRes)
		qDur = time.Since(start)
	}()
	go func() {
		defer wg.Done()
		start := time.Now()
		timeout := cfg.RustTimeout
		if deadline, ok := ctx.Deadline(); ok {
			if remain := time.Until(deadline); remain < timeout {
				timeout = remain
			}
		}
		if timeout < time.Second {
			timeout = time.Second
		}
		rctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		vResp, vErr = bridge.Run(rctx, cfg.RustBin, bridge.Request{
			Root:         in.Root,
			Mock:         cfg.Mock,
			Model:        cfg.VulnModel,
			BaseURL:      cfg.BaseURL,
			TimeoutSecs:  int(cfg.ModelTimeout.Seconds()),
			MaxTokens:    cfg.MaxTokens,
			MaxFiles:     cfg.MaxFiles,
			MaxFileBytes: cfg.MaxFileBytes,
		})
		vDur = time.Since(start)
	}()
	wg.Wait()

	if qErr != nil {
		rep.Errors = append(rep.Errors, "quality scan: "+qErr.Error())
		rep.Partial = true
	}
	rep.FilesScanned.Quality = qRes.FilesScanned
	rep.FilesSkipped.Quality = qRes.FilesSkipped
	rep.BytesScanned = qRes.Bytes
	for _, f := range qRes.Findings {
		rep.Findings = append(rep.Findings, report.Finding{
			Agent:    "quality",
			Source:   "heuristic",
			Rule:     f.Rule,
			File:     f.File,
			Line:     f.Line,
			Severity: f.Severity,
			Message:  f.Message,
			Snippet:  f.Snippet,
		})
	}
	rep.Findings = append(rep.Findings, qFound...)
	rep.ModelCalls = append(rep.ModelCalls, qCalls...)

	if vErr != nil {
		rep.Errors = append(rep.Errors, "vulnerability agent: "+vErr.Error())
		rep.Partial = true
	} else {
		rep.FilesScanned.Vulnerability = vResp.FilesScanned
		rep.FilesSkipped.Vulnerability = vResp.FilesSkipped
		if vResp.Error != nil && *vResp.Error != "" {
			rep.Errors = append(rep.Errors, "vulnerability agent: "+*vResp.Error)
			rep.Partial = true
		}
		for _, f := range vResp.Findings {
			sev := f.Severity
			if sev == "" {
				sev = f.HeuristicSeverity
			}
			rep.Findings = append(rep.Findings, report.Finding{
				Agent:    "vulnerability",
				Source:   "heuristic",
				Rule:     f.Rule,
				File:     f.File,
				Line:     f.Line,
				Severity: sev,
				Verdict:  f.Verdict,
				Message:  f.Detail,
				Fix:      f.Fix,
				Snippet:  f.Snippet,
			})
		}
		rep.ModelCalls = append(rep.ModelCalls, vResp.ModelCalls...)
	}
	rep.TimingMS = report.Timing{
		Fetch:              in.FetchMS,
		QualityAgent:       qDur.Milliseconds(),
		VulnerabilityAgent: vDur.Milliseconds(),
		Total:              time.Since(in.Started).Milliseconds(),
	}
	if len(rep.Findings) == 0 && len(rep.Errors) > 0 {
		rep.Status = "failed"
	}
	rep.Finalize(time.Now())
	return rep
}

func reviewQuality(ctx context.Context, cfg config.Config, res quality.Result) ([]report.Finding, []report.ModelCall) {
	call := report.ModelCall{
		Agent:       "quality",
		Model:       cfg.QualityModel,
		UsageSource: "absent",
	}
	if cfg.Mock {
		call.Mock = true
		call.UsageSource = "mock"
		call.LatencyMS = 0
		return nil, []report.ModelCall{call}
	}
	client := model.Client{BaseURL: cfg.BaseURL, APIKey: cfg.APIKey, Timeout: cfg.ModelTimeout}
	mctx, cancel := context.WithTimeout(ctx, cfg.ModelTimeout)
	defer cancel()
	content, got := client.Chat(mctx, cfg.QualityModel, qualitySystem, qualityPrompt(res), cfg.MaxTokens)
	got.Agent = "quality"
	if got.Error != "" && content == "" {
		return nil, []report.ModelCall{got}
	}
	raw := model.ExtractJSON(content)
	if raw == "" {
		if got.Error == "" {
			got.Error = "model reply was not JSON"
		}
		return nil, []report.ModelCall{got}
	}
	var parsed struct {
		Findings []struct {
			File       string `json:"file"`
			Line       int    `json:"line"`
			Severity   string `json:"severity"`
			Title      string `json:"title"`
			Detail     string `json:"detail"`
			Suggestion string `json:"suggestion"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		if got.Error == "" {
			got.Error = "model reply was not the expected JSON"
		}
		return nil, []report.ModelCall{got}
	}
	var out []report.Finding
	for _, f := range parsed.Findings {
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		switch sev {
		case "info", "low", "medium", "high", "critical":
		default:
			sev = "info"
		}
		msg := strings.TrimSpace(f.Title)
		if f.Detail != "" {
			if msg != "" {
				msg += ". "
			}
			msg += strings.TrimSpace(f.Detail)
		}
		if msg == "" {
			continue
		}
		out = append(out, report.Finding{
			Agent:    "quality",
			Source:   "model",
			Rule:     "model_review",
			File:     f.File,
			Line:     f.Line,
			Severity: sev,
			Message:  msg,
			Fix:      strings.TrimSpace(f.Suggestion),
		})
		if len(out) == 20 {
			break
		}
	}
	return out, []report.ModelCall{got}
}

const qualitySystem = "You review code quality. Return only JSON of the form " +
	`{"findings":[{"file":"","line":1,"severity":"info|low|medium|high","title":"","detail":"","suggestion":""}]}. ` +
	"Mention only issues you can support from the excerpts. Do not invent files."

func qualityPrompt(res quality.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Files scanned: %d. Heuristic findings: %d.\n", res.FilesScanned, len(res.Findings))
	limit := len(res.Findings)
	if limit > 25 {
		limit = 25
	}
	for _, f := range res.Findings[:limit] {
		fmt.Fprintf(&b, "- %s %s:%d %s\n  %s\n", f.Rule, f.File, f.Line, f.Message, clip(f.Snippet, 180))
	}
	if b.Len() > 8000 {
		return b.String()[:8000]
	}
	return b.String()
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
