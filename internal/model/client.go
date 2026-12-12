// Package model calls GMI's OpenAI-compatible chat API.
// Token fields are copied from the response. Absent fields stay nil.
package model

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"twin-scan/internal/report"
)

type Client struct {
	BaseURL string
	APIKey  string
	HTTP    *http.Client
}

func (c Client) Chat(ctx context.Context, modelID, system, user string, maxTokens int) (string, report.ModelCall) {
	started := time.Now()
	call := report.ModelCall{
		Model:       modelID,
		UsageSource: "absent",
	}
	if strings.TrimSpace(c.APIKey) == "" {
		call.Error = "GMI_MAAS_API_KEY is not set"
		call.LatencyMS = time.Since(started).Milliseconds()
		return "", call
	}
	if maxTokens <= 0 {
		maxTokens = 1200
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
		call.Error = err.Error()
		call.LatencyMS = time.Since(started).Milliseconds()
		return "", call
	}
	url := strings.TrimRight(c.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		call.Error = err.Error()
		call.LatencyMS = time.Since(started).Milliseconds()
		return "", call
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Content-Type", "application/json")
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 90 * time.Second}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		call.Error = redact(err.Error(), c.APIKey)
		call.LatencyMS = time.Since(started).Milliseconds()
		return "", call
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	status := resp.StatusCode
	call.HTTPStatus = &status
	call.LatencyMS = time.Since(started).Milliseconds()
	if err != nil {
		call.Error = "read body: " + err.Error()
		return "", call
	}
	content, usage, apiErr := parseChatBody(body)
	call.UsageSource = usage.Source
	call.PromptTokens = usage.Prompt
	call.CompletionTokens = usage.Completion
	call.TotalTokens = usage.Total
	if resp.StatusCode >= 400 && apiErr == "" {
		apiErr = fmt.Sprintf("http %d", resp.StatusCode)
	}
	if apiErr != "" {
		call.Error = apiErr
	}
	return content, call
}

type usageFields struct {
	Source     string
	Prompt     *int
	Completion *int
	Total      *int
}

func parseChatBody(body []byte) (content string, usage usageFields, apiErr string) {
	usage.Source = "absent"
	if len(bytes.TrimSpace(body)) == 0 {
		return "", usage, ""
	}
	var parsed struct {
		Choices []struct {
			Message struct {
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
		return "", usage, "response was not json"
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		apiErr = parsed.Error.Message
	}
	if len(parsed.Choices) > 0 {
		content = parsed.Choices[0].Message.Content
	}
	if parsed.Usage == nil {
		return content, usage, apiErr
	}
	u := parsed.Usage
	prompt := first(u.PromptTokens, u.InputTokens)
	completion := first(u.CompletionTokens, u.OutputTokens)
	total := u.TotalTokens
	if prompt == nil && completion == nil && total == nil {
		return content, usage, apiErr
	}
	usage.Source = "api"
	usage.Prompt = prompt
	usage.Completion = completion
	usage.Total = total
	return content, usage, apiErr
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

func redact(msg, key string) string {
	if key == "" {
		return msg
	}
	return strings.ReplaceAll(msg, key, "[redacted]")
}
