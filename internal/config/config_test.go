package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadConfig(t *testing.T) {
	yaml := `
server:
  hostname: "testhost"
  check_interval: 5s

thresholds:
  cpu:
    warning: 70
    critical: 90
    warning_duration: 5m
    critical_duration: 3m
  memory:
    warning: 80
    critical: 90
  disk:
    warning: 80
    critical: 90
    path: "/"
  temperature:
    warning: 65
    critical: 80
  load:
    warning_ratio: 0.7
    critical_ratio: 1.0
  swap:
    warning: 30
    critical: 50

email:
  smtp_host: "smtp.test.com"
  smtp_port: 587
  username: "user"
  password: "pass"
  from: "test@test.com"
  to:
    - "admin@test.com"

alerts:
  debounce:
    warning: 30m
    critical: 10m
    security: 5m
  max_history: 50
`
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Server.Hostname != "testhost" {
		t.Errorf("hostname = %q, want %q", cfg.Server.Hostname, "testhost")
	}
	if cfg.Server.CheckInterval != 5*time.Second {
		t.Errorf("check_interval = %v, want %v", cfg.Server.CheckInterval, 5*time.Second)
	}
	if cfg.Thresholds.CPU.Warning != 70 {
		t.Errorf("cpu warning = %v, want 70", cfg.Thresholds.CPU.Warning)
	}
	if cfg.Thresholds.CPU.Critical != 90 {
		t.Errorf("cpu critical = %v, want 90", cfg.Thresholds.CPU.Critical)
	}
	if cfg.Thresholds.CPU.WarningDuration != 5*time.Minute {
		t.Errorf("cpu warning_duration = %v, want 5m", cfg.Thresholds.CPU.WarningDuration)
	}
	if cfg.Thresholds.CPU.CriticalDuration != 3*time.Minute {
		t.Errorf("cpu critical_duration = %v, want 3m", cfg.Thresholds.CPU.CriticalDuration)
	}
	if cfg.Email.SMTPHost != "smtp.test.com" {
		t.Errorf("smtp_host = %q, want %q", cfg.Email.SMTPHost, "smtp.test.com")
	}
	if len(cfg.Email.To) != 1 || cfg.Email.To[0] != "admin@test.com" {
		t.Errorf("email.to = %v, want [admin@test.com]", cfg.Email.To)
	}
	if cfg.Alerts.MaxHistory != 50 {
		t.Errorf("max_history = %d, want 50", cfg.Alerts.MaxHistory)
	}
}

func TestLoadConfig_Defaults(t *testing.T) {
	yaml := `
server:
  hostname: "test"
`
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Server.CheckInterval != 10*time.Second {
		t.Errorf("default check_interval = %v, want 10s", cfg.Server.CheckInterval)
	}
	if cfg.Thresholds.Disk.Path != "/" {
		t.Errorf("default disk path = %q, want /", cfg.Thresholds.Disk.Path)
	}
	if cfg.Alerts.MaxHistory != 100 {
		t.Errorf("default max_history = %d, want 100", cfg.Alerts.MaxHistory)
	}
	if cfg.Email.SMTPPort != 587 {
		t.Errorf("default smtp_port = %d, want 587", cfg.Email.SMTPPort)
	}
}

func TestLoadConfig_EnvOverride(t *testing.T) {
	yaml := `
server:
  hostname: "test"
email:
  username: "original"
  password: "original"
`
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SMTP_USER", "envuser")
	t.Setenv("SMTP_PASS", "envpass")

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Email.Username != "envuser" {
		t.Errorf("username = %q, want %q", cfg.Email.Username, "envuser")
	}
	if cfg.Email.Password != "envpass" {
		t.Errorf("password = %q, want %q", cfg.Email.Password, "envpass")
	}
}

func TestLoadConfig_FileNotFound(t *testing.T) {
	_, err := LoadConfig("/nonexistent/config.yaml")
	if err == nil {
		t.Error("expected error for missing file")
	}
}

func TestLoadConfig_InvalidYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(":::invalid"), 0644); err != nil {
		t.Fatal(err)
	}

	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for invalid YAML")
	}
}
