package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"twin-scan/internal/config"
	"twin-scan/internal/fetch"
	"twin-scan/internal/jobs"
	"twin-scan/internal/pipeline"
	"twin-scan/internal/report"
)

//go:embed web/index.html
var indexHTML []byte

// Server is the long-lived HTTP process Agentbox health-checks on port 8080.
type Server struct {
	cfg     config.Config
	jobs    *jobs.Store
	pending atomic.Int32
	sem     chan struct{}
}

func New(cfg config.Config, store *jobs.Store) *Server {
	_ = os.MkdirAll(cfg.WorkDir, 0o700)
	return &Server{cfg: cfg, jobs: store, sem: make(chan struct{}, 1)}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("HEAD /health", s.health)
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("POST /scan", s.scan)
	mux.HandleFunc("GET /jobs/{id}", s.job)
	mux.HandleFunc("GET /jobs/{id}/{view}", s.job)
	return mux
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(indexHTML)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	rust := "missing"
	if rustOK(s.cfg.RustBin) {
		rust = "ok"
	}
	key := "missing"
	if s.cfg.APIKey != "" {
		key = "present"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"mock":          s.cfg.Mock,
		"rust_bin":      rust,
		"api_key":       key,
		"quality_model": s.cfg.QualityModel,
		"vuln_model":    s.cfg.VulnModel,
	})
}

func (s *Server) scan(w http.ResponseWriter, r *http.Request) {
	if !s.reserve() {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many scans are already queued"})
		return
	}
	ct := r.Header.Get("Content-Type")
	if strings.Contains(ct, "application/json") {
		s.scanJSON(w, r)
		return
	}
	s.scanForm(w, r)
}

func (s *Server) scanJSON(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RepoURL string `json:"repo_url"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&body); err != nil {
		s.releasePending()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	repo := strings.TrimSpace(body.RepoURL)
	if err := fetch.ValidateRepoURL(repo, nil); err != nil {
		s.releasePending()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	job := s.jobs.Create()
	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": job.ID, "status": job.Status})
	go s.runClone(job.ID, repo)
}

func (s *Server) scanForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBytes+1<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		s.releasePending()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not read the form"})
		return
	}
	repo := strings.TrimSpace(r.FormValue("repo_url"))
	file, hdr, err := r.FormFile("archive")
	if err != nil && !errors.Is(err, http.ErrMissingFile) {
		s.releasePending()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not read the zip"})
		return
	}
	if err == nil {
		defer file.Close()
		dir, extractErr := s.extractUpload(file)
		if extractErr != nil {
			s.releasePending()
			status := http.StatusBadRequest
			if errors.Is(extractErr, fetch.ErrTooBig) || errors.Is(extractErr, fetch.ErrTooMany) {
				status = http.StatusRequestEntityTooLarge
			}
			writeJSON(w, status, map[string]string{"error": extractErr.Error()})
			return
		}
		job := s.jobs.Create()
		writeJSON(w, http.StatusAccepted, map[string]string{"job_id": job.ID, "status": job.Status})
		go s.runDir(job.ID, dir, report.Source{Kind: "zip", Name: filepath.Base(hdr.Filename)})
		return
	}
	if repo == "" {
		s.releasePending()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provide a repo_url or a zip archive"})
		return
	}
	if err := fetch.ValidateRepoURL(repo, nil); err != nil {
		s.releasePending()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	job := s.jobs.Create()
	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": job.ID, "status": job.Status})
	go s.runClone(job.ID, repo)
}

func (s *Server) extractUpload(file io.Reader) (string, error) {
	tmp, err := os.CreateTemp("", "twin-scan-*.zip")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(file, s.cfg.MaxBytes+1))
	if err != nil {
		tmp.Close()
		return "", err
	}
	if n > s.cfg.MaxBytes {
		tmp.Close()
		return "", fetch.ErrTooBig
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	f, err := os.Open(tmp.Name())
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(s.cfg.WorkDir, "scan-")
	if err != nil {
		return "", err
	}
	if err := fetch.ExtractZip(f, info.Size(), dir, s.cfg.MaxBytes, s.cfg.MaxFiles); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

func (s *Server) runClone(id, repoURL string) {
	s.jobs.SetStatus(id, "queued")
	s.sem <- struct{}{}
	defer s.finishSlot()
	s.jobs.SetRunning(id)
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.JobTimeout)
	defer cancel()
	fetchCtx, fetchCancel := context.WithTimeout(ctx, s.cfg.FetchTimeout)
	defer fetchCancel()
	dir, err := os.MkdirTemp(s.cfg.WorkDir, "scan-")
	if err != nil {
		s.jobs.Fail(id, err.Error())
		return
	}
	defer os.RemoveAll(dir)
	if err := fetch.Clone(fetchCtx, repoURL, dir); err != nil {
		s.jobs.Fail(id, err.Error())
		return
	}
	fetchMS := time.Since(started).Milliseconds()
	files, total, err := fetch.Measure(dir)
	if err != nil {
		s.jobs.Fail(id, err.Error())
		return
	}
	if files > s.cfg.MaxFiles {
		s.jobs.Fail(id, fetch.ErrTooMany.Error())
		return
	}
	if total > s.cfg.MaxBytes {
		s.jobs.Fail(id, fetch.ErrTooBig.Error())
		return
	}
	s.complete(ctx, id, dir, report.Source{Kind: "git", Name: repoURL}, fetchMS, started)
}

func (s *Server) runDir(id, dir string, source report.Source) {
	s.jobs.SetStatus(id, "queued")
	s.sem <- struct{}{}
	defer s.finishSlot()
	defer os.RemoveAll(dir)
	s.jobs.SetRunning(id)
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.JobTimeout)
	defer cancel()
	s.complete(ctx, id, dir, source, 0, started)
}

func (s *Server) complete(ctx context.Context, id, dir string, source report.Source, fetchMS int64, started time.Time) {
	rep := pipeline.Run(ctx, s.cfg, pipeline.Input{
		JobID:   id,
		Root:    dir,
		Source:  source,
		FetchMS: fetchMS,
		Started: started,
	})
	s.jobs.Finish(id, rep)
}

func (s *Server) job(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	view := r.PathValue("view")
	job, ok := s.jobs.Get(id)
	if !ok || id == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "job not found"})
		return
	}
	switch view {
	case "":
		writeJSON(w, http.StatusOK, job)
	case "report.md":
		if job.Report == nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "report is not ready"})
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = io.WriteString(w, report.Markdown(*job.Report))
	case "report.html":
		if job.Report == nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "report is not ready"})
			return
		}
		html, err := report.HTML(*job.Report)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not render the report"})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, html)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "job not found"})
	}
}

func (s *Server) reserve() bool {
	n := s.pending.Add(1)
	if s.cfg.MaxPending > 0 && int(n) > s.cfg.MaxPending {
		s.pending.Add(-1)
		return false
	}
	return true
}

func (s *Server) releasePending() { s.pending.Add(-1) }

func (s *Server) finishSlot() {
	<-s.sem
	s.pending.Add(-1)
}

func rustOK(bin string) bool {
	if bin == "" {
		return false
	}
	if strings.ContainsAny(bin, `/\`) {
		st, err := os.Stat(bin)
		return err == nil && !st.IsDir()
	}
	_, err := exec.LookPath(bin)
	return err == nil
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(body)
}
