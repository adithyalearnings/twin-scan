package config

import "testing"

func TestLoadDefaultsAndBaseURLForms(t *testing.T) {
	t.Setenv("GMI_MAAS_BASE_URL", "https://api.gmi-serving.com")
	t.Setenv("QUALITY_MODEL", "")
	t.Setenv("VULN_MODEL", "")
	t.Setenv("SCANNER_MAX_TOKENS", "")
	t.Setenv("SCANNER_MODEL_TIMEOUT", "")
	cfg := Load()
	if cfg.BaseURL != "https://api.gmi-serving.com/v1" {
		t.Fatalf("base %s", cfg.BaseURL)
	}
	if cfg.QualityModel != "Qwen/Qwen3.8-Max" {
		t.Fatalf("quality %s", cfg.QualityModel)
	}
	if cfg.VulnModel != "deepseek-ai/DeepSeek-V4-Pro" {
		t.Fatalf("vuln %s", cfg.VulnModel)
	}
	if cfg.MaxTokens != 1024 {
		t.Fatalf("max tokens %d", cfg.MaxTokens)
	}
	if cfg.ModelTimeout.Seconds() != 90 {
		t.Fatalf("timeout %s", cfg.ModelTimeout)
	}
	if cfg.BatchBytes != 24*1024 || cfg.MaxBatches != 6 || cfg.RustTimeout.Seconds() != 300 {
		t.Fatalf("batch %d %d vuln %s", cfg.BatchBytes, cfg.MaxBatches, cfg.RustTimeout)
	}

	t.Setenv("GMI_MAAS_BASE_URL", "https://api.gmi-serving.com/v1/")
	t.Setenv("QUALITY_MODEL", "custom/quality")
	t.Setenv("SCANNER_MAX_TOKENS", "2048")
	t.Setenv("SCANNER_MODEL_TIMEOUT", "12")
	cfg = Load()
	if cfg.BaseURL != "https://api.gmi-serving.com/v1" {
		t.Fatalf("base with v1 %s", cfg.BaseURL)
	}
	if cfg.QualityModel != "custom/quality" || cfg.MaxTokens != 2048 || cfg.ModelTimeout.Seconds() != 12 {
		t.Fatalf("%+v", cfg)
	}
}
