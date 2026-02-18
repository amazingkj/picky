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

	// Server defaults.
	if cfg.Server.CheckInterval != 10*time.Second {
		t.Errorf("default check_interval = %v, want 10s", cfg.Server.CheckInterval)
	}
	if cfg.Server.DashboardAddr != ":9090" {
		t.Errorf("default dashboard_addr = %q, want :9090", cfg.Server.DashboardAddr)
	}

	// Threshold defaults.
	if cfg.Thresholds.CPU.Warning != 70 {
		t.Errorf("default cpu.warning = %v, want 70", cfg.Thresholds.CPU.Warning)
	}
	if cfg.Thresholds.CPU.Critical != 90 {
		t.Errorf("default cpu.critical = %v, want 90", cfg.Thresholds.CPU.Critical)
	}
	if cfg.Thresholds.CPU.WarningDuration != 5*time.Minute {
		t.Errorf("default cpu.warning_duration = %v, want 5m", cfg.Thresholds.CPU.WarningDuration)
	}
	if cfg.Thresholds.CPU.CriticalDuration != 3*time.Minute {
		t.Errorf("default cpu.critical_duration = %v, want 3m", cfg.Thresholds.CPU.CriticalDuration)
	}
	if cfg.Thresholds.Memory.Warning != 80 {
		t.Errorf("default memory.warning = %v, want 80", cfg.Thresholds.Memory.Warning)
	}
	if cfg.Thresholds.Memory.Critical != 90 {
		t.Errorf("default memory.critical = %v, want 90", cfg.Thresholds.Memory.Critical)
	}
	if cfg.Thresholds.Disk.Warning != 80 {
		t.Errorf("default disk.warning = %v, want 80", cfg.Thresholds.Disk.Warning)
	}
	if cfg.Thresholds.Disk.Critical != 90 {
		t.Errorf("default disk.critical = %v, want 90", cfg.Thresholds.Disk.Critical)
	}
	if cfg.Thresholds.Disk.Path != "/" {
		t.Errorf("default disk.path = %q, want /", cfg.Thresholds.Disk.Path)
	}
	if cfg.Thresholds.Temperature.Warning != 65 {
		t.Errorf("default temperature.warning = %v, want 65", cfg.Thresholds.Temperature.Warning)
	}
	if cfg.Thresholds.Temperature.Critical != 80 {
		t.Errorf("default temperature.critical = %v, want 80", cfg.Thresholds.Temperature.Critical)
	}
	if cfg.Thresholds.Load.WarningRatio != 0.7 {
		t.Errorf("default load.warning_ratio = %v, want 0.7", cfg.Thresholds.Load.WarningRatio)
	}
	if cfg.Thresholds.Load.CriticalRatio != 1.0 {
		t.Errorf("default load.critical_ratio = %v, want 1.0", cfg.Thresholds.Load.CriticalRatio)
	}
	if cfg.Thresholds.Swap.Warning != 30 {
		t.Errorf("default swap.warning = %v, want 30", cfg.Thresholds.Swap.Warning)
	}
	if cfg.Thresholds.Swap.Critical != 50 {
		t.Errorf("default swap.critical = %v, want 50", cfg.Thresholds.Swap.Critical)
	}

	// Security defaults.
	if cfg.Security.SSHFailThreshold != 10 {
		t.Errorf("default ssh_fail_threshold = %d, want 10", cfg.Security.SSHFailThreshold)
	}
	if cfg.Security.SSHFailWindow != 5*time.Minute {
		t.Errorf("default ssh_fail_window = %v, want 5m", cfg.Security.SSHFailWindow)
	}

	// Alert defaults.
	if cfg.Alerts.MaxHistory != 100 {
		t.Errorf("default max_history = %d, want 100", cfg.Alerts.MaxHistory)
	}
	if cfg.Alerts.Debounce.Warning != 30*time.Minute {
		t.Errorf("default debounce.warning = %v, want 30m", cfg.Alerts.Debounce.Warning)
	}
	if cfg.Alerts.Debounce.Critical != 10*time.Minute {
		t.Errorf("default debounce.critical = %v, want 10m", cfg.Alerts.Debounce.Critical)
	}
	if cfg.Alerts.Debounce.Security != 5*time.Minute {
		t.Errorf("default debounce.security = %v, want 5m", cfg.Alerts.Debounce.Security)
	}

	// Email defaults.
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

func TestLoadConfig_ValidationFailsWarningGeCritical(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{
			"cpu warning >= critical",
			"server:\n  hostname: test\nthresholds:\n  cpu:\n    warning: 90\n    critical: 70\n",
		},
		{
			"memory warning >= critical",
			"server:\n  hostname: test\nthresholds:\n  memory:\n    warning: 95\n    critical: 90\n",
		},
		{
			"load warning_ratio >= critical_ratio",
			"server:\n  hostname: test\nthresholds:\n  load:\n    warning_ratio: 1.5\n    critical_ratio: 1.0\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.yaml")
			os.WriteFile(path, []byte(tt.yaml), 0644)

			_, err := LoadConfig(path)
			if err == nil {
				t.Error("expected validation error")
			}
		})
	}
}
