// Package jobs keeps scan state in memory and, when a directory is set, on
// the sandbox disk. It is not an external database: deleting the sandbox
// deletes the jobs.
package jobs

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"twin-scan/internal/report"
)

type Job struct {
	ID        string         `json:"job_id"`
	Status    string         `json:"status"`
	Error     string         `json:"error,omitempty"`
	Report    *report.Report `json:"report,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

type Store struct {
	mu   sync.Mutex
	jobs map[string]*Job
	dir  string
}

func New(dir string) *Store {
	s := &Store{jobs: map[string]*Job{}, dir: dir}
	if dir != "" {
		_ = os.MkdirAll(dir, 0o700)
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			var job Job
			if json.Unmarshal(raw, &job) == nil && job.ID != "" {
				copied := job
				s.jobs[job.ID] = &copied
			}
		}
	}
	return s
}

func (s *Store) Create() *Job {
	id := newID()
	now := time.Now().UTC()
	job := &Job{ID: id, Status: "pending", CreatedAt: now, UpdatedAt: now}
	s.mu.Lock()
	s.jobs[id] = job
	s.mu.Unlock()
	s.persist(job)
	return clone(job)
}

func (s *Store) Get(id string) (*Job, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
	if !ok {
		return nil, false
	}
	return clone(job), true
}

func (s *Store) SetStatus(id, status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if job, ok := s.jobs[id]; ok && job.Status != "completed" && job.Status != "failed" {
		job.Status = status
		job.UpdatedAt = time.Now().UTC()
		s.persistLocked(job)
	}
}

func (s *Store) SetRunning(id string) {
	s.SetStatus(id, "running")
}

func (s *Store) Finish(id string, rep report.Report) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
	if !ok {
		return
	}
	job.Status = rep.Status
	if job.Status == "" {
		job.Status = "completed"
	}
	job.Report = &rep
	job.UpdatedAt = time.Now().UTC()
	if len(rep.Errors) > 0 && rep.Status == "failed" {
		job.Error = rep.Errors[0]
	}
	s.persistLocked(job)
}

func (s *Store) Fail(id, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
	if !ok {
		return
	}
	job.Status = "failed"
	job.Error = message
	job.UpdatedAt = time.Now().UTC()
	s.persistLocked(job)
}

func (s *Store) persist(job *Job) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.persistLocked(job)
}

func (s *Store) persistLocked(job *Job) {
	if s.dir == "" {
		return
	}
	raw, err := json.Marshal(job)
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(s.dir, job.ID+".json"), raw, 0o600)
}

func clone(job *Job) *Job {
	raw, err := json.Marshal(job)
	if err != nil {
		cp := *job
		return &cp
	}
	var out Job
	if err := json.Unmarshal(raw, &out); err != nil {
		cp := *job
		return &cp
	}
	return &out
}

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return hex.EncodeToString([]byte(time.Now().UTC().Format("20060102150405.000000")))
	}
	return hex.EncodeToString(b[:])
}
