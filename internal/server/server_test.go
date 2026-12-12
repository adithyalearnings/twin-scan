package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"twin-scan/internal/config"
	"twin-scan/internal/jobs"
)

func TestHealthAndRejectsPrivateRepo(t *testing.T) {
	cfg := config.Load()
	cfg.Mock = true
	cfg.WorkDir = t.TempDir()
	cfg.JobDir = t.TempDir()
	h := New(cfg, jobs.New(cfg.JobDir)).Handler()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(`"status":"ok"`)) {
		t.Fatalf("health %d %s", rec.Code, rec.Body)
	}

	body := bytes.NewBufferString(`{"repo_url":"https://127.0.0.1/repo.git"}`)
	req = httptest.NewRequest(http.MethodPost, "/scan", body)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("private url status %d %s", rec.Code, rec.Body)
	}
}

func TestMockZipEndToEnd(t *testing.T) {
	bin := os.Getenv("SCANNER_RUST_BIN")
	if bin == "" {
		t.Skip("SCANNER_RUST_BIN is not set")
	}
	example := filepath.Join("..", "..", "examples", "vulnerable-app")
	if _, err := os.Stat(example); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	err := filepath.Walk(example, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, err := filepath.Rel(example, path)
		if err != nil {
			return err
		}
		w, err := zw.Create(filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(w, f)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	part, err := mw.CreateFormFile("archive", "vulnerable-app.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	cfg := config.Load()
	cfg.Mock = true
	cfg.RustBin = bin
	cfg.WorkDir = t.TempDir()
	cfg.JobDir = t.TempDir()
	cfg.MaxBytes = 5 << 20
	cfg.JobTimeout = 60 * time.Second
	cfg.RustTimeout = 30 * time.Second
	h := New(cfg, jobs.New(cfg.JobDir)).Handler()
	ts := httptest.NewServer(h)
	defer ts.Close()

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/scan", &form)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusAccepted {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("scan %d %s", res.StatusCode, b)
	}
	var accepted struct {
		JobID string `json:"job_id"`
	}
	if err := json.NewDecoder(res.Body).Decode(&accepted); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	var job struct {
		Status string `json:"status"`
		Report *struct {
			FilesScanned struct {
				Quality       int `json:"quality"`
				Vulnerability int `json:"vulnerability"`
			} `json:"files_scanned"`
			Timing struct {
				QualityAgent       int64 `json:"quality_agent"`
				VulnerabilityAgent int64 `json:"vulnerability_agent"`
			} `json:"timing_ms"`
			TokenTotals struct {
				UsageSource  string `json:"usage_source"`
				PromptTokens *int   `json:"prompt_tokens"`
			} `json:"token_totals"`
			ModelCalls []struct {
				Agent       string `json:"agent"`
				UsageSource string `json:"usage_source"`
				Prompt      *int   `json:"prompt_tokens"`
				Mock        bool   `json:"mock"`
			} `json:"model_calls"`
			Findings []struct {
				Agent   string `json:"agent"`
				Rule    string `json:"rule"`
				File    string `json:"file"`
				Verdict string `json:"verdict"`
			} `json:"findings"`
			Mock bool `json:"mock"`
		} `json:"report"`
	}
	for time.Now().Before(deadline) {
		res, err := http.Get(ts.URL + "/jobs/" + accepted.JobID)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if err := json.Unmarshal(body, &job); err != nil {
			t.Fatal(err)
		}
		if job.Status == "completed" || job.Status == "failed" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if job.Status != "completed" || job.Report == nil {
		t.Fatalf("status %s report nil %v", job.Status, job.Report == nil)
	}
	if !job.Report.Mock || job.Report.TokenTotals.UsageSource != "mock" || job.Report.TokenTotals.PromptTokens != nil {
		t.Fatalf("tokens %+v", job.Report.TokenTotals)
	}
	if job.Report.FilesScanned.Quality < 3 || job.Report.FilesScanned.Vulnerability < 3 {
		t.Fatalf("files %+v", job.Report.FilesScanned)
	}
	if job.Report.Timing.QualityAgent < 0 || job.Report.Timing.VulnerabilityAgent < 0 {
		t.Fatalf("timing %+v", job.Report.Timing)
	}
	rules := map[string]bool{}
	agents := map[string]bool{}
	var safeSQL bool
	for _, f := range job.Report.Findings {
		rules[f.Rule] = true
		agents[f.Agent] = true
		if f.File == "safe.py" && (f.Rule == "sql_injection" || f.Rule == "hardcoded_secret" || f.Rule == "unsafe_deserialization") {
			safeSQL = true
		}
	}
	for _, rule := range []string{"todo_marker", "long_function", "empty_error_handler", "deep_nesting", "sql_injection", "command_injection", "unsafe_deserialization", "weak_crypto", "path_traversal", "risky_dependency", "aws_access_key"} {
		if !rules[rule] {
			t.Errorf("missing rule %s", rule)
		}
	}
	if safeSQL {
		t.Fatal("safe.py produced a finding it should not")
	}
	if !agents["quality"] || !agents["vulnerability"] {
		t.Fatalf("agents %+v", agents)
	}
	sawQuality, sawVuln := false, false
	for _, c := range job.Report.ModelCalls {
		if c.UsageSource != "mock" || !c.Mock || c.Prompt != nil {
			t.Errorf("call %+v", c)
		}
		if c.Agent == "quality" {
			sawQuality = true
		}
		if c.Agent == "vulnerability" {
			sawVuln = true
		}
	}
	if !sawQuality || !sawVuln {
		t.Fatalf("model calls %+v", job.Report.ModelCalls)
	}

	md, err := http.Get(ts.URL + "/jobs/" + accepted.JobID + "/report.md")
	if err != nil {
		t.Fatal(err)
	}
	defer md.Body.Close()
	text, _ := io.ReadAll(md.Body)
	if md.StatusCode != 200 || !bytes.Contains(text, []byte("Twin Scan report")) || !bytes.Contains(text, []byte("n/a")) {
		t.Fatalf("markdown %d %s", md.StatusCode, text[:min(200, len(text))])
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
