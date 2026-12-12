// Package report is the merged scan document both agents contribute to.
package report

import (
	"fmt"
	"strings"
	"time"
)

type ModelCall struct {
	Agent            string `json:"agent"`
	Model            string `json:"model"`
	Mock             bool   `json:"mock"`
	UsageSource      string `json:"usage_source"`
	PromptTokens     *int   `json:"prompt_tokens"`
	CompletionTokens *int   `json:"completion_tokens"`
	TotalTokens      *int   `json:"total_tokens"`
	LatencyMS        int64  `json:"latency_ms"`
	HTTPStatus       *int   `json:"http_status,omitempty"`
	Error            string `json:"error,omitempty"`
}

type Finding struct {
	Agent    string `json:"agent"`
	Source   string `json:"source"`
	Rule     string `json:"rule,omitempty"`
	File     string `json:"file"`
	Line     int    `json:"line,omitempty"`
	Severity string `json:"severity"`
	Verdict  string `json:"verdict,omitempty"`
	Message  string `json:"message"`
	Fix      string `json:"fix,omitempty"`
	Snippet  string `json:"snippet,omitempty"`
}

type Source struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

type FileCounts struct {
	Quality       int `json:"quality"`
	Vulnerability int `json:"vulnerability"`
}

type Timing struct {
	Total              int64 `json:"total"`
	Fetch              int64 `json:"fetch"`
	QualityAgent       int64 `json:"quality_agent"`
	VulnerabilityAgent int64 `json:"vulnerability_agent"`
}

type Counts struct {
	BySeverity    map[string]int `json:"by_severity"`
	Quality       map[string]int `json:"quality"`
	Vulnerability map[string]int `json:"vulnerability"`
	ByVerdict     map[string]int `json:"by_verdict"`
}

// TokenTotals sums only API-reported counts. A null field means at least one
// included call did not report that number, so the sum is not invented.
type TokenTotals struct {
	PromptTokens     *int   `json:"prompt_tokens"`
	CompletionTokens *int   `json:"completion_tokens"`
	TotalTokens      *int   `json:"total_tokens"`
	UsageSource      string `json:"usage_source"`
	Calls            int    `json:"calls"`
	APICalls         int    `json:"api_calls"`
}

type Report struct {
	JobID        string      `json:"job_id"`
	Status       string      `json:"status"`
	Mock         bool        `json:"mock"`
	Partial      bool        `json:"partial"`
	StartedAt    string      `json:"started_at"`
	FinishedAt   string      `json:"finished_at"`
	Source       Source      `json:"source"`
	FilesScanned FileCounts  `json:"files_scanned"`
	FilesSkipped FileCounts  `json:"files_skipped"`
	BytesScanned int64       `json:"bytes_scanned"`
	TimingMS     Timing      `json:"timing_ms"`
	Counts       Counts      `json:"counts"`
	TokenTotals  TokenTotals `json:"token_totals"`
	ModelCalls   []ModelCall `json:"model_calls"`
	Findings     []Finding   `json:"findings"`
	Notes        []string    `json:"notes,omitempty"`
	Errors       []string    `json:"errors,omitempty"`
}

func (r *Report) Finalize(finished time.Time) {
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	if r.ModelCalls == nil {
		r.ModelCalls = []ModelCall{}
	}
	r.FinishedAt = finished.UTC().Format(time.RFC3339)
	r.Counts = Counts{
		BySeverity:    map[string]int{},
		Quality:       map[string]int{},
		Vulnerability: map[string]int{},
		ByVerdict:     map[string]int{},
	}
	for _, f := range r.Findings {
		sev := f.Severity
		if sev == "" {
			sev = "info"
		}
		r.Counts.BySeverity[sev]++
		switch f.Agent {
		case "vulnerability":
			r.Counts.Vulnerability[sev]++
			if f.Verdict != "" {
				r.Counts.ByVerdict[f.Verdict]++
			}
		default:
			r.Counts.Quality[sev]++
		}
	}
	r.TokenTotals = sumTokens(r.ModelCalls)
}

func sumTokens(calls []ModelCall) TokenTotals {
	out := TokenTotals{Calls: len(calls), UsageSource: "none"}
	if len(calls) == 0 {
		return out
	}
	sources := map[string]int{}
	var prompt, completion, total int
	promptOK, completionOK, totalOK := true, true, true
	api := 0
	for _, c := range calls {
		sources[c.UsageSource]++
		if c.UsageSource != "api" {
			continue
		}
		api++
		if c.PromptTokens == nil {
			promptOK = false
		} else {
			prompt += *c.PromptTokens
		}
		if c.CompletionTokens == nil {
			completionOK = false
		} else {
			completion += *c.CompletionTokens
		}
		if c.TotalTokens == nil {
			totalOK = false
		} else {
			total += *c.TotalTokens
		}
	}
	out.APICalls = api
	switch {
	case api == 0 && sources["mock"] == len(calls):
		out.UsageSource = "mock"
	case api == 0 && sources["absent"] > 0:
		out.UsageSource = "absent"
	case api == len(calls):
		out.UsageSource = "api"
	case api > 0:
		out.UsageSource = "mixed"
	default:
		out.UsageSource = "absent"
	}
	if api > 0 && promptOK {
		out.PromptTokens = &prompt
	}
	if api > 0 && completionOK {
		out.CompletionTokens = &completion
	}
	if api > 0 && totalOK {
		out.TotalTokens = &total
	}
	return out
}

func Markdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Twin Scan report\n\n")
	fmt.Fprintf(&b, "Job `%s` · status `%s`", r.JobID, r.Status)
	if r.Mock {
		b.WriteString(" · mock mode")
	}
	if r.Partial {
		b.WriteString(" · partial")
	}
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "Source: %s", r.Source.Kind)
	if r.Source.Name != "" {
		fmt.Fprintf(&b, " `%s`", strings.ReplaceAll(r.Source.Name, "`", "'"))
	}
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "Files scanned: quality %d, vulnerability %d. Bytes scanned by the quality pass: %d.\n\n",
		r.FilesScanned.Quality, r.FilesScanned.Vulnerability, r.BytesScanned)
	fmt.Fprintf(&b, "Wall clock: total %d ms, fetch %d ms, quality agent %d ms, vulnerability agent %d ms.\n\n",
		r.TimingMS.Total, r.TimingMS.Fetch, r.TimingMS.QualityAgent, r.TimingMS.VulnerabilityAgent)
	fmt.Fprintf(&b, "Token totals: source `%s`, api calls %d. Prompt %s, completion %s, total %s.\n\n",
		r.TokenTotals.UsageSource, r.TokenTotals.APICalls,
		tok(r.TokenTotals.PromptTokens), tok(r.TokenTotals.CompletionTokens), tok(r.TokenTotals.TotalTokens))
	b.WriteString("## Counts\n\n")
	b.WriteString("| Severity | All | Quality | Vulnerability |\n| --- | ---: | ---: | ---: |\n")
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		fmt.Fprintf(&b, "| %s | %d | %d | %d |\n", sev,
			r.Counts.BySeverity[sev], r.Counts.Quality[sev], r.Counts.Vulnerability[sev])
	}
	if len(r.Counts.ByVerdict) > 0 {
		b.WriteString("\nVerdicts:")
		for _, v := range []string{"real", "false_positive", "unsure", "unreviewed"} {
			if n, ok := r.Counts.ByVerdict[v]; ok {
				fmt.Fprintf(&b, " %s %d;", v, n)
			}
		}
		b.WriteString("\n")
	}
	b.WriteString("\n## Model calls\n\n")
	if len(r.ModelCalls) == 0 {
		b.WriteString("No model calls.\n")
	}
	for _, c := range r.ModelCalls {
		fmt.Fprintf(&b, "- %s · `%s` · usage `%s` · prompt %s · completion %s · total %s · %d ms",
			c.Agent, c.Model, c.UsageSource, tok(c.PromptTokens), tok(c.CompletionTokens), tok(c.TotalTokens), c.LatencyMS)
		if c.Mock {
			b.WriteString(" · mock")
		}
		if c.Error != "" {
			fmt.Fprintf(&b, " · error: %s", c.Error)
		}
		b.WriteString("\n")
	}
	b.WriteString("\n## Findings\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("No findings.\n")
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "### %s %s", strings.ToUpper(f.Severity), or(f.Rule, f.Source))
		if f.File != "" {
			fmt.Fprintf(&b, " · `%s`", strings.ReplaceAll(f.File, "`", "'"))
			if f.Line > 0 {
				fmt.Fprintf(&b, ":%d", f.Line)
			}
		}
		b.WriteString("\n\n")
		if f.Verdict != "" {
			fmt.Fprintf(&b, "Verdict: `%s`. ", f.Verdict)
		}
		b.WriteString(f.Message)
		b.WriteString("\n")
		if f.Fix != "" {
			fmt.Fprintf(&b, "\nFix: %s\n", f.Fix)
		}
		if f.Snippet != "" {
			fmt.Fprintf(&b, "\n```\n%s\n```\n", f.Snippet)
		}
		b.WriteString("\n")
	}
	if len(r.Errors) > 0 {
		b.WriteString("## Errors\n\n")
		for _, e := range r.Errors {
			fmt.Fprintf(&b, "- %s\n", e)
		}
	}
	if len(r.Notes) > 0 {
		b.WriteString("\n## Notes\n\n")
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
	}
	return b.String()
}

func tok(n *int) string {
	if n == nil {
		return "n/a"
	}
	return fmt.Sprintf("%d", *n)
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
