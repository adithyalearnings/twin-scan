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
		qFound, qCalls = reviewQuality(ctx, cfg, in.Root)
		qDur = time.Since(start)
	}()
	go func() {
		defer wg.Done()
		start := time.Now()
		budget := cfg.RustTimeout
		killAfter := budget + 20*time.Second
		if deadline, ok := ctx.Deadline(); ok {
			if remain := time.Until(deadline); remain < killAfter {
				killAfter = remain
			}
		}
		if killAfter < time.Second {
			killAfter = time.Second
		}
		rustBudget := budget
		if rustBudget+15*time.Second > killAfter && killAfter > 15*time.Second {
			rustBudget = killAfter - 15*time.Second
		}
		if rustBudget < time.Second {
			rustBudget = killAfter
		}
		rctx, cancel := context.WithTimeout(ctx, killAfter)
		defer cancel()
		vResp, vErr = bridge.Run(rctx, cfg.RustBin, bridge.Request{
			Root:         in.Root,
			Mock:         cfg.Mock,
			Model:        cfg.VulnModel,
			BaseURL:      cfg.BaseURL,
			TimeoutSecs:  int(cfg.ModelTimeout.Seconds()),
			BudgetSecs:   int(rustBudget.Seconds()),
			BatchBytes:   cfg.BatchBytes,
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
	}
	if vErr == nil || vResp.FilesScanned > 0 || len(vResp.Findings) > 0 || len(vResp.ModelCalls) > 0 {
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

func reviewQuality(ctx context.Context, cfg config.Config, root string) ([]report.Finding, []report.ModelCall) {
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
	batches := quality.SourceBatches(root, cfg.BatchBytes, cfg.MaxBatches, cfg.MaxFiles, cfg.MaxFileBytes)
	if len(batches) == 0 {
		call.Error = "no source text to review"
		return nil, []report.ModelCall{call}
	}
	client := model.Client{BaseURL: cfg.BaseURL, APIKey: cfg.APIKey, Timeout: cfg.ModelTimeout}
	var out []report.Finding
	var calls []report.ModelCall
	for _, batch := range batches {
		if ctx.Err() != nil {
			stopped := report.ModelCall{Agent: "quality", Model: cfg.QualityModel, UsageSource: "absent", Error: "quality review stopped: " + ctx.Err().Error()}
			calls = append(calls, stopped)
			break
		}
		mctx, cancel := context.WithTimeout(ctx, cfg.ModelTimeout)
		content, got := client.Chat(mctx, cfg.QualityModel, qualitySystem, batch, cfg.MaxTokens)
		cancel()
		got.Agent = "quality"
		if got.Error == "" && content != "" {
			parsed, err := parseQualityJSON(content)
			if err != nil {
				got.Error = "model reply was not the expected JSON"
			} else {
				out = append(out, parsed...)
			}
		} else if got.Error == "" && strings.TrimSpace(content) == "" {
			got.Error = "model reply was not JSON"
		}
		calls = append(calls, got)
		if len(out) >= 20 {
			break
		}
	}
	if len(out) > 20 {
		out = out[:20]
	}
	return out, calls
}

func parseQualityJSON(content string) ([]report.Finding, error) {
	raw := model.ExtractJSON(content)
	if raw == "" {
		return nil, fmt.Errorf("not json")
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
		return nil, err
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
	}
	return out, nil
}

const qualitySystem = "You review code quality. Return only JSON of the form " +
	`{"findings":[{"file":"","line":1,"severity":"info|low|medium|high","title":"","detail":"","suggestion":""}]}. ` +
	"Mention only issues you can support from the excerpts. Do not invent files. Keep the answer short."
