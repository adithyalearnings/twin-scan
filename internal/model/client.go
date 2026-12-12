// Package model calls GMI's OpenAI-compatible chat API.
// Token fields are copied from the response. Absent fields stay nil.
// reasoning_content is never used as the answer.
package model

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"twin-scan/internal/report"
)

const (
	DefaultBaseURL = "https://api.gmi-serving.com/v1"
	DefaultTimeout = 45 * time.Second
	// errNotJSON is rewritten by Chat with the HTTP status and a short body snippet.
	errNotJSON = "response was not json"
)

var bearerPattern = regexp.MustCompile(`(?i)bearer\s+\S+`)

type Client struct {
	BaseURL string
	APIKey  string
	HTTP    *http.Client
	Timeout time.Duration
}

func (c Client) Chat(ctx context.Context, modelID, system, user string, maxTokens int) (string, report.ModelCall) {
	started := time.Now()
	call := report.ModelCall{
		Model:       modelID,
		UsageSource: "absent",
	}
	endpoint := ChatURL(c.BaseURL)
	path := requestPath(endpoint)
	if strings.TrimSpace(c.APIKey) == "" {
		call.Error = withPath("GMI_MAAS_API_KEY is not set", path)
		call.LatencyMS = time.Since(started).Milliseconds()
		return "", call
	}
	if maxTokens <= 0 {
		maxTokens = 4096
	}
	payload := map[string]any{
		"model":       modelID,
		"temperature": 0,
		"max_tokens":  maxTokens,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		call.Error = withPath(err.Error(), path)
		call.LatencyMS = time.Since(started).Milliseconds()
		return "", call
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		call.Error = withPath(scrub(err.Error(), c.APIKey), path)
		call.LatencyMS = time.Since(started).Milliseconds()
		return "", call
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Content-Type", "application/json")
	httpClient := c.HTTP
	if httpClient == nil {
		limit := c.Timeout
		if limit <= 0 {
			limit = DefaultTimeout
		}
		httpClient = &http.Client{Timeout: limit}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		msg := scrub(err.Error(), c.APIKey)
		if isTimeout(err) {
			limit := c.Timeout
			if limit <= 0 {
				limit = DefaultTimeout
			}
			msg = fmt.Sprintf("model request timed out after %s", limit)
		}
		call.Error = withPath(msg, path)
		call.LatencyMS = time.Since(started).Milliseconds()
		return "", call
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	status := resp.StatusCode
	call.HTTPStatus = &status
	call.LatencyMS = time.Since(started).Milliseconds()
	if err != nil {
		call.Error = withPath("read body: "+scrub(err.Error(), c.APIKey), path)
		return "", call
	}
	content, usage, finish, apiErr := parseChatBody(body)
	call.UsageSource = usage.Source
	call.PromptTokens = usage.Prompt
	call.CompletionTokens = usage.Completion
	call.TotalTokens = usage.Total
	if apiErr == errNotJSON {
		apiErr = fmt.Sprintf("http %d response was not json: %s", status, clipRunes(scrub(string(bytes.TrimSpace(body)), c.APIKey), 200))
	}
	if content == "" && finish == "length" && apiErr == "" {
		apiErr = "model returned empty content with finish_reason length; the token budget was used before an answer. reasoning_content is ignored. Raise SCANNER_MAX_TOKENS (default 4096)."
	}
	if resp.StatusCode >= 400 && apiErr == "" {
		apiErr = fmt.Sprintf("http %d", resp.StatusCode)
	}
	if apiErr != "" {
		call.Error = withPath(scrub(apiErr, c.APIKey), path)
	}
	return content, call
}

// NormalizeBaseURL trims a trailing slash and appends /v1 when the root
// does not already end in /v1. An empty value uses the GMI default.
func NormalizeBaseURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		s = DefaultBaseURL
	}
	s = strings.TrimRight(s, "/")
	if !strings.HasSuffix(strings.ToLower(s), "/v1") {
		s += "/v1"
	}
	return s
}

// ChatURL is the chat completions endpoint for a base URL in either form.
func ChatURL(base string) string {
	return NormalizeBaseURL(base) + "/chat/completions"
}

func requestPath(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Path == "" {
		return "/v1/chat/completions"
	}
	return u.Path
}

func withPath(msg, path string) string {
	if path == "" {
		return msg
	}
	return msg + " path=" + path
}

type usageFields struct {
	Source     string
	Prompt     *int
	Completion *int
	Total      *int
}

func parseChatBody(body []byte) (content string, usage usageFields, finish, apiErr string) {
	usage.Source = "absent"
	if len(bytes.TrimSpace(body)) == 0 {
		return "", usage, "", ""
	}
	var parsed struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens     *int `json:"prompt_tokens"`
			CompletionTokens *int `json:"completion_tokens"`
			TotalTokens      *int `json:"total_tokens"`
			InputTokens      *int `json:"input_tokens"`
			OutputTokens     *int `json:"output_tokens"`
		} `json:"usage"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", usage, "", errNotJSON
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		apiErr = parsed.Error.Message
	}
	if len(parsed.Choices) > 0 {
		// Content only. A null content field unmarshals as "".
		// reasoning_content is not a field on this struct, so it is discarded.
		content = parsed.Choices[0].Message.Content
		finish = parsed.Choices[0].FinishReason
	}
	if parsed.Usage == nil {
		return content, usage, finish, apiErr
	}
	u := parsed.Usage
	prompt := first(u.PromptTokens, u.InputTokens)
	completion := first(u.CompletionTokens, u.OutputTokens)
	total := u.TotalTokens
	if prompt == nil && completion == nil && total == nil {
		return content, usage, finish, apiErr
	}
	usage.Source = "api"
	usage.Prompt = prompt
	usage.Completion = completion
	usage.Total = total
	return content, usage, finish, apiErr
}

func first(vals ...*int) *int {
	for _, v := range vals {
		if v != nil {
			return v
		}
	}
	return nil
}

// ExtractJSON returns the outermost object in a model reply, including
// replies wrapped in a markdown fence.
func ExtractJSON(content string) string {
	s := strings.TrimSpace(content)
	if strings.HasPrefix(s, "```") {
		s = strings.TrimPrefix(s, "```")
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[i+1:]
		}
		s = strings.TrimSuffix(strings.TrimSpace(s), "```")
		s = strings.TrimSpace(s)
	}
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end < start {
		return ""
	}
	return s[start : end+1]
}

func scrub(msg, key string) string {
	if key != "" {
		msg = strings.ReplaceAll(msg, key, "[redacted]")
	}
	return bearerPattern.ReplaceAllString(msg, "Bearer [redacted]")
}

func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
