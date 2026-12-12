package model

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseUsageFromAPIBody(t *testing.T) {
	content, usage, apiErr := parseChatBody([]byte(`{"choices":[{"message":{"content":"{\"findings\":[]}"}}],"usage":{"prompt_tokens":11,"completion_tokens":4,"total_tokens":15}}`))
	if apiErr != "" || usage.Source != "api" || content == "" {
		t.Fatalf("content %q usage %+v err %s", content, usage, apiErr)
	}
	if *usage.Prompt != 11 || *usage.Completion != 4 || *usage.Total != 15 {
		t.Fatalf("usage %+v", usage)
	}
}

func TestParseUsageAliasesDoNotInventTotal(t *testing.T) {
	_, usage, _ := parseChatBody([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"input_tokens":3,"output_tokens":4}}`))
	if usage.Source != "api" || *usage.Prompt != 3 || *usage.Completion != 4 || usage.Total != nil {
		t.Fatalf("usage %+v", usage)
	}
}

func TestParseMissingUsageStaysAbsent(t *testing.T) {
	_, usage, _ := parseChatBody([]byte(`{"choices":[{"message":{"content":"hi"}}]}`))
	if usage.Source != "absent" || usage.Prompt != nil || usage.Total != nil {
		t.Fatalf("usage %+v", usage)
	}
}

func TestZeroTokensStayZero(t *testing.T) {
	_, usage, _ := parseChatBody([]byte(`{"choices":[{"message":{"content":""}}],"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}`))
	if usage.Source != "api" || *usage.Prompt != 0 || *usage.Total != 0 {
		t.Fatalf("usage %+v", usage)
	}
}

func TestChatReadsUsageFromHTTP(t *testing.T) {
	var sawAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/chat/completions" {
			t.Errorf("path %s", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		if !bytesContains(body, "Qwen/Qwen3-Coder-480B-A35B-Instruct-FP8") {
			t.Errorf("body %s", body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"findings\":[]}"}}],"usage":{"prompt_tokens":21,"completion_tokens":8,"total_tokens":29}}`))
	}))
	defer srv.Close()
	c := Client{BaseURL: srv.URL, APIKey: "test-key", HTTP: srv.Client()}
	content, call := c.Chat(context.Background(), "Qwen/Qwen3-Coder-480B-A35B-Instruct-FP8", "sys", "user", 100)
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
