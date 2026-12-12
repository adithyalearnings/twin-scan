package report

import (
	"strings"
	"testing"
	"time"
)

func TestTokenTotalsDoNotInventMissingNumbers(t *testing.T) {
	p, c, total := 10, 4, 14
	r := Report{ModelCalls: []ModelCall{
		{Agent: "quality", Model: "q", UsageSource: "api", PromptTokens: &p, CompletionTokens: &c, TotalTokens: &total},
		{Agent: "vulnerability", Model: "v", UsageSource: "mock", Mock: true},
	}}
	r.Finalize(time.Now())
	if r.TokenTotals.UsageSource != "mixed" {
		t.Fatalf("source %s", r.TokenTotals.UsageSource)
	}
	if r.TokenTotals.PromptTokens == nil || *r.TokenTotals.PromptTokens != 10 {
		t.Fatalf("prompt %+v", r.TokenTotals.PromptTokens)
	}
	md := Markdown(r)
	if !strings.Contains(md, "usage `mock`") || !strings.Contains(md, "n/a") {
		t.Fatalf("markdown missing mock marker:\n%s", md)
	}
}

func TestAllMockTotalsStayNull(t *testing.T) {
	r := Report{ModelCalls: []ModelCall{
		{UsageSource: "mock", Mock: true},
		{UsageSource: "mock", Mock: true},
	}}
	r.Finalize(time.Now())
	if r.TokenTotals.UsageSource != "mock" || r.TokenTotals.PromptTokens != nil || r.TokenTotals.TotalTokens != nil {
		t.Fatalf("%+v", r.TokenTotals)
	}
	if r.TokenTotals.APICalls != 0 {
		t.Fatal(r.TokenTotals.APICalls)
	}
}

func TestIncompleteAPISumStaysNull(t *testing.T) {
	p := 3
	r := Report{ModelCalls: []ModelCall{
		{UsageSource: "api", PromptTokens: &p},
		{UsageSource: "api", PromptTokens: &p},
	}}
	r.Finalize(time.Now())
	// Both calls omit completion and total, so those sums stay null.
	// Prompt was present on both, so the prompt sum is the real 6.
	if r.TokenTotals.UsageSource != "api" || r.TokenTotals.PromptTokens == nil || *r.TokenTotals.PromptTokens != 6 {
		t.Fatalf("%+v", r.TokenTotals)
	}
	if r.TokenTotals.CompletionTokens != nil || r.TokenTotals.TotalTokens != nil {
		t.Fatalf("invented %+v", r.TokenTotals)
	}
}

func TestCountsAndHTML(t *testing.T) {
	r := Report{JobID: "abc", Findings: []Finding{
		{Agent: "quality", Severity: "low", Message: "long"},
		{Agent: "vulnerability", Severity: "high", Verdict: "real", Message: "sql"},
		{Agent: "vulnerability", Severity: "medium", Verdict: "unsure", Message: "path"},
	}}
	r.Finalize(time.Now())
	if r.Counts.Quality["low"] != 1 || r.Counts.Vulnerability["high"] != 1 || r.Counts.ByVerdict["unsure"] != 1 {
		t.Fatalf("%+v", r.Counts)
	}
	html, err := HTML(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html, "Twin Scan") || !strings.Contains(html, "n/a") {
		t.Fatalf("html missing expected text")
	}
}
