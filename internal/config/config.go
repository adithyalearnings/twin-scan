// Package config reads process environment for the Go orchestrator.
// Model ids come from QUALITY_MODEL and VULN_MODEL. GMI_MODELS is ignored
// because Agentbox can inject an internal id that is not a chat model.
package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"twin-scan/internal/model"
)

const (
	// Qwen/Qwen3-Coder-480B-A35B-Instruct-FP8 is still on the model doc page
	// and was not in the sandbox GET /v1/models list. Qwen/Qwen3.8-Max was.
	DefaultQualityModel = "Qwen/Qwen3.8-Max"
	DefaultVulnModel    = "deepseek-ai/DeepSeek-V4-Pro"
	DefaultBaseURL      = model.DefaultBaseURL
)

type Config struct {
	Bind         string
	Port         int
	Mock         bool
	APIKey       string
	BaseURL      string
	QualityModel string
	VulnModel    string
	MaxTokens    int
	BatchBytes   int
	MaxBatches   int
	RustBin      string
	MaxBytes     int64
	MaxFiles     int
	MaxFileBytes int64
	FetchTimeout time.Duration
	ModelTimeout time.Duration
	JobTimeout   time.Duration
	RustTimeout  time.Duration
	JobDir       string
	MaxPending   int
	WorkDir      string
}

func Load() Config {
	return Config{
		Bind:         env("SCANNER_BIND", "0.0.0.0"),
		Port:         envInt("PORT", 8080),
		Mock:         envBool("SCANNER_MOCK"),
		APIKey:       strings.TrimSpace(os.Getenv("GMI_MAAS_API_KEY")),
		BaseURL:      model.NormalizeBaseURL(env("GMI_MAAS_BASE_URL", DefaultBaseURL)),
		QualityModel: env("QUALITY_MODEL", DefaultQualityModel),
		VulnModel:    env("VULN_MODEL", DefaultVulnModel),
		MaxTokens:    envInt("SCANNER_MAX_TOKENS", model.DefaultMaxTokens),
		BatchBytes:   envInt("SCANNER_BATCH_BYTES", 24*1024),
		MaxBatches:   envInt("SCANNER_MAX_BATCHES", 6),
		RustBin:      env("SCANNER_RUST_BIN", "vulnscan"),
		MaxBytes:     envInt64("SCANNER_MAX_BYTES", 20<<20),
		MaxFiles:     envInt("SCANNER_MAX_FILES", 1500),
		MaxFileBytes: envInt64("SCANNER_MAX_FILE_BYTES", 512<<10),
		FetchTimeout: secs("SCANNER_FETCH_TIMEOUT", 45),
		ModelTimeout: secs("SCANNER_MODEL_TIMEOUT", 90),
		JobTimeout:   secs("SCANNER_JOB_TIMEOUT", 600),
		RustTimeout:  vulnTimeout(),
		JobDir:       env("SCANNER_JOB_DIR", filepath.Join(os.TempDir(), "twin-scan-jobs")),
		MaxPending:   envInt("SCANNER_MAX_PENDING", 8),
		WorkDir:      env("SCANNER_WORK_DIR", filepath.Join(os.TempDir(), "twin-scan-work")),
	}
}

func env(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return v
}

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func envInt64(key string, fallback int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func secs(key string, fallback int) time.Duration {
	return time.Duration(envInt(key, fallback)) * time.Second
}

// vulnTimeout is the whole vulnerability-agent budget. SCANNER_VULN_TIMEOUT
// wins. SCANNER_RUST_TIMEOUT is the previous name and still applies when the
// new variable is unset.
func vulnTimeout() time.Duration {
	if strings.TrimSpace(os.Getenv("SCANNER_VULN_TIMEOUT")) != "" {
		return secs("SCANNER_VULN_TIMEOUT", 300)
	}
	if strings.TrimSpace(os.Getenv("SCANNER_RUST_TIMEOUT")) != "" {
		return secs("SCANNER_RUST_TIMEOUT", 300)
	}
	return 300 * time.Second
}
