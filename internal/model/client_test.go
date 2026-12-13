package model

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseUsageFromAPIBody(t *testing.T) {
	content, usage, _, apiErr := parseChatBody([]byte(`{"choices":[{"message":{"content":"{\"findings\":[]}"}}],"usage":{"prompt_tokens":11,"completion_tokens":4,"total_tokens":15}}`))
	if apiErr != "" || usage.Source != "api" || content == "" {
		t.Fatalf("content %q usage %+v err %s", content, usage, apiErr)
	}
	if *usage.Prompt != 11 || *usage.Completion != 4 || *usage.Total != 15 {
		t.Fatalf("usage %+v", usage)
	}
}

func TestParseUsageAliasesDoNotInventTotal(t *testing.T) {
	_, usage, _, _ := parseChatBody([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"input_tokens":3,"output_tokens":4}}`))
	if usage.Source != "api" || *usage.Prompt != 3 || *usage.Completion != 4 || usage.Total != nil {
		t.Fatalf("usage %+v", usage)
	}
}

func TestParseMissingUsageStaysAbsent(t *testing.T) {
	_, usage, _, _ := parseChatBody([]byte(`{"choices":[{"message":{"content":"hi"}}]}`))
	if usage.Source != "absent" || usage.Prompt != nil || usage.Total != nil {
		t.Fatalf("usage %+v", usage)
	}
}

func TestZeroTokensStayZero(t *testing.T) {
	_, usage, _, _ := parseChatBody([]byte(`{"choices":[{"message":{"content":""}}],"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}`))
	if usage.Source != "api" || *usage.Prompt != 0 || *usage.Total != 0 {
		t.Fatalf("usage %+v", usage)
	}
}

func TestChatReadsUsageFromHTTP(t *testing.T) {
	var sawAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path %s", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		if !bytesContains(body, "Qwen/Qwen3.8-Max") {
			t.Errorf("body %s", body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"findings\":[]}"}}],"usage":{"prompt_tokens":21,"completion_tokens":8,"total_tokens":29}}`))
	}))
	defer srv.Close()
	c := Client{BaseURL: srv.URL, APIKey: "test-key", HTTP: srv.Client()}
	content, call := c.Chat(context.Background(), "Qwen/Qwen3.8-Max", "sys", "user", 100)
	if sawAuth != "Bearer test-key" {
		t.Fatalf("auth %q", sawAuth)
	}
	if call.UsageSource != "api" || call.Error != "" || content == "" {
		t.Fatalf("call %+v content %q", call, content)
	}
	if call.PromptTokens == nil || *call.PromptTokens != 21 || *call.CompletionTokens != 8 || *call.TotalTokens != 29 {
		t.Fatalf("tokens %+v %+v %+v", call.PromptTokens, call.CompletionTokens, call.TotalTokens)
	}
	if call.Mock {
		t.Fatal("mock")
	}
}

func TestNormalizeBaseURLBothForms(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "https://api.gmi-serving.com/v1"},
		{"https://api.gmi-serving.com", "https://api.gmi-serving.com/v1"},
		{"https://api.gmi-serving.com/", "https://api.gmi-serving.com/v1"},
		{"https://api.gmi-serving.com/v1", "https://api.gmi-serving.com/v1"},
		{"https://api.gmi-serving.com/v1/", "https://api.gmi-serving.com/v1"},
	}
	for _, tc := range cases {
		if got := NormalizeBaseURL(tc.in); got != tc.want {
			t.Fatalf("%q -> %q, want %q", tc.in, got, tc.want)
		}
	}
	if got := ChatURL("https://api.gmi-serving.com"); got != "https://api.gmi-serving.com/v1/chat/completions" {
		t.Fatal(got)
	}
	if got := ChatURL("https://api.gmi-serving.com/v1/"); got != "https://api.gmi-serving.com/v1/chat/completions" {
		t.Fatal(got)
	}
}

func TestChatRequestsV1ForBothBaseForms(t *testing.T) {
	var sawPath string
	var sawMax int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawPath = r.URL.Path
		var payload struct {
			MaxTokens int `json:"max_tokens"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &payload)
		sawMax = payload.MaxTokens
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok","reasoning_content":"do not use"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	defer srv.Close()
	for _, base := range []string{srv.URL, srv.URL + "/v1", srv.URL + "/v1/"} {
		content, call := (Client{BaseURL: base, APIKey: "k", HTTP: srv.Client()}).Chat(context.Background(), "Qwen/Qwen3.8-Max", "s", "u", 0)
		if sawPath != "/v1/chat/completions" {
			t.Fatalf("base %s path %s", base, sawPath)
		}
		if sawMax != 1024 {
			t.Fatalf("max_tokens %d", sawMax)
		}
		if content != "ok" || strings.Contains(content, "do not use") || call.Error != "" {
			t.Fatalf("content %q call %+v", content, call)
		}
	}
}

func TestEmptyContentWithFinishReasonLength(t *testing.T) {
	content, usage, finish, apiErr := parseChatBody([]byte(`{"choices":[{"message":{"content":"","reasoning_content":"the secret reasoning"},"finish_reason":"length"}],"usage":{"prompt_tokens":85,"completion_tokens":5,"total_tokens":90}}`))
	if content != "" || strings.Contains(content, "secret reasoning") {
		t.Fatalf("content %q", content)
	}
	if finish != "length" || apiErr != "" {
		t.Fatalf("finish %q err %q", finish, apiErr)
	}
	if usage.Source != "api" || *usage.Prompt != 85 || *usage.Completion != 5 || *usage.Total != 90 {
		t.Fatalf("usage %+v", usage)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":null,"reasoning_content":"only reasoning"},"finish_reason":"length"}],"usage":{"prompt_tokens":85,"completion_tokens":5,"total_tokens":90}}`))
	}))
	defer srv.Close()
	got, call := (Client{BaseURL: srv.URL + "/v1", APIKey: "k", HTTP: srv.Client()}).Chat(context.Background(), "deepseek-ai/DeepSeek-V4-Pro", "s", "u", 4096)
	if got != "" || strings.Contains(call.Error, "only reasoning") {
		t.Fatalf("content %q error %q", got, call.Error)
	}
	if !strings.Contains(call.Error, "finish_reason length") || !strings.Contains(call.Error, "path=/v1/chat/completions") {
		t.Fatalf("error %q", call.Error)
	}
	if call.UsageSource != "api" || call.PromptTokens == nil || *call.PromptTokens != 85 || *call.CompletionTokens != 5 || *call.TotalTokens != 90 {
		t.Fatalf("tokens %+v", call)
	}
}

func TestNonJSONIncludesStatusSnippetAndScrubsKey(t *testing.T) {
	const key = "super-secret-key-value"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(522)
		_, _ = io.WriteString(w, "gateway "+key+" blew up Bearer "+key+" afterwards")
	}))
	defer srv.Close()
	_, call := (Client{BaseURL: srv.URL, APIKey: key, HTTP: srv.Client()}).Chat(context.Background(), "Qwen/Qwen3.8-Max", "s", "u", 4096)
	if strings.Contains(call.Error, key) {
		t.Fatalf("key leaked: %q", call.Error)
	}
	if !strings.Contains(call.Error, "http 522") || !strings.Contains(call.Error, "response was not json") || !strings.Contains(call.Error, "gateway [redacted]") {
		t.Fatalf("error %q", call.Error)
	}
	if !strings.Contains(call.Error, "path=/v1/chat/completions") || !strings.Contains(call.Error, "Bearer [redacted]") {
		t.Fatalf("error %q", call.Error)
	}
}

func TestParseSSEKeepsContentDropsReasoningAndCopiesUsage(t *testing.T) {
	body := "" +
		"data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"think about it\"}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"findings\\\":[]}\"}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":4,\"total_tokens\":15}}\n\n" +
		"data: [DONE]\n"
	content, usage, finish, apiErr, ok := ParseSSE(body)
	if !ok || apiErr != "" {
		t.Fatalf("ok %v err %s", ok, apiErr)
	}
	if content != `{"findings":[]}` || strings.Contains(content, "think") {
		t.Fatalf("content %q", content)
	}
	if finish != "stop" || usage.Source != "api" || *usage.Prompt != 11 || *usage.Completion != 4 || *usage.Total != 15 {
		t.Fatalf("finish %s usage %+v", finish, usage)
	}
	_, absent, _, _, ok := ParseSSE("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n")
	if !ok || absent.Source != "absent" || absent.Prompt != nil {
		t.Fatalf("missing usage %+v", absent)
	}
}

func TestChatReadsSSEAndFallsBackWhenStreamIsRejected(t *testing.T) {
	stream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !bytes.Contains(body, []byte(`"stream":true`)) {
			t.Errorf("expected a stream request, body %s", body)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"secret reasoning\"}}]}\n\n"+
			"data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":1,\"total_tokens\":3}}\n\n"+
			"data: [DONE]\n")
	}))
	defer stream.Close()
	content, call := (Client{BaseURL: stream.URL, APIKey: "k", HTTP: stream.Client()}).Chat(context.Background(), "Qwen/Qwen3.8-Max", "s", "u", 1024)
	if content != "ok" || strings.Contains(content, "secret") || call.Error != "" {
		t.Fatalf("content %q call %+v", content, call)
	}
	if call.UsageSource != "api" || *call.PromptTokens != 2 || *call.TotalTokens != 3 {
		t.Fatalf("usage %+v", call)
	}

	var sawStream bool
	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte(`"stream":true`)) {
			sawStream = true
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":{"message":"stream unsupported"}}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"plain"},"finish_reason":"stop"}],"usage":{"prompt_tokens":8,"completion_tokens":1,"total_tokens":9}}`)
	}))
	defer fallback.Close()
	content, call = (Client{BaseURL: fallback.URL, APIKey: "k", HTTP: fallback.Client()}).Chat(context.Background(), "m", "s", "u", 128)
	if !sawStream || content != "plain" || call.Error != "" || *call.PromptTokens != 8 {
		t.Fatalf("fallback content %q call %+v stream %v", content, call, sawStream)
	}
}

func TestMissingKeyDoesNotInventUsage(t *testing.T) {
	c := Client{BaseURL: "http://127.0.0.1:1", APIKey: ""}
	_, call := c.Chat(context.Background(), "m", "s", "u", 10)
	if call.UsageSource != "absent" || call.PromptTokens != nil || call.Error == "" {
		t.Fatalf("%+v", call)
	}
}

func TestExtractJSONFence(t *testing.T) {
	got := ExtractJSON("```json\n{\"findings\":[]}\n```")
	if got != `{"findings":[]}` {
		t.Fatalf("%q", got)
	}
}

func bytesContains(b []byte, sub string) bool {
	return len(b) >= len(sub) && (string(b) == sub || len(sub) == 0 || contains(string(b), sub))
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
