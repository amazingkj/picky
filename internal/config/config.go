package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server     ServerConfig     `yaml:"server"`
	Thresholds ThresholdsConfig `yaml:"thresholds"`
	Security   SecurityConfig   `yaml:"security"`
	Email      EmailConfig      `yaml:"email"`
	Webhook    WebhookConfig    `yaml:"webhook"`
	Alerts     AlertsConfig     `yaml:"alerts"`
	Report     ReportConfig     `yaml:"report"`
}

type ServerConfig struct {
	Hostname      string        `yaml:"hostname"`
	CheckInterval time.Duration `yaml:"check_interval"`
	DashboardAddr string        `yaml:"dashboard_addr"`
}

type ThresholdsConfig struct {
	CPU         CPUThreshold         `yaml:"cpu"`
	Memory      PercentThreshold     `yaml:"memory"`
	Disk        DiskThreshold        `yaml:"disk"`
	Inode       PercentThreshold     `yaml:"inode"`
	Temperature TemperatureThreshold `yaml:"temperature"`
	Load        LoadThreshold        `yaml:"load"`
	Swap        PercentThreshold     `yaml:"swap"`
}

type CPUThreshold struct {
	Warning          float64       `yaml:"warning"`
	Critical         float64       `yaml:"critical"`
	WarningDuration  time.Duration `yaml:"warning_duration"`
	CriticalDuration time.Duration `yaml:"critical_duration"`
}

type PercentThreshold struct {
	Warning  float64 `yaml:"warning"`
	Critical float64 `yaml:"critical"`
}

type DiskThreshold struct {
	Warning  float64 `yaml:"warning"`
	Critical float64 `yaml:"critical"`
	Path     string  `yaml:"path"`
}

type TemperatureThreshold struct {
	Warning  float64 `yaml:"warning"`
	Critical float64 `yaml:"critical"`
}

type LoadThreshold struct {
	WarningRatio  float64 `yaml:"warning_ratio"`
	CriticalRatio float64 `yaml:"critical_ratio"`
}

type SecurityConfig struct {
	WatchFiles        []string      `yaml:"watch_files"`
	WatchUserFiles    []string      `yaml:"watch_user_files"`
	SSHFailThreshold  int           `yaml:"ssh_fail_threshold"`
	SSHFailWindow     time.Duration `yaml:"ssh_fail_window"`
	ScanPaths         []string      `yaml:"scan_paths"`
	UFWBlockThreshold int           `yaml:"ufw_block_threshold"`
	UFWBlockWindow    time.Duration `yaml:"ufw_block_window"`
	WatchServices     []string      `yaml:"watch_services"`
	AllowedCountries  []string      `yaml:"allowed_countries"`
	SSHWhitelistIPs   []string      `yaml:"ssh_whitelist_ips"`
}

type EmailConfig struct {
	SMTPHost string   `yaml:"smtp_host"`
	SMTPPort int      `yaml:"smtp_port"`
	Username string   `yaml:"username"`
	Password string   `yaml:"password"`
	From     string   `yaml:"from"`
	To       []string `yaml:"to"`
}

type WebhookConfig struct {
	URL    string `yaml:"url"`
	Type   string `yaml:"type"`    // "slack", "discord", "telegram", or empty for generic
	ChatID string `yaml:"chat_id"` // required for Telegram
}

type AlertsConfig struct {
	Debounce   DebounceConfig `yaml:"debounce"`
	MaxHistory int            `yaml:"max_history"`
}

type DebounceConfig struct {
	Warning  time.Duration `yaml:"warning"`
	Critical time.Duration `yaml:"critical"`
	Security time.Duration `yaml:"security"`
}

type ReportConfig struct {
	DailySchedule   string   `yaml:"daily_schedule"`
	IncludeSections []string `yaml:"include_sections"`
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	cfg := &Config{}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	applyEnvOverrides(cfg)
	applyDefaults(cfg)

	if err := validate(cfg); err != nil {
		return nil, fmt.Errorf("config validation: %w", err)
	}

	return cfg, nil
}

func applyEnvOverrides(cfg *Config) {
	if v := os.Getenv("SMTP_USER"); v != "" {
		cfg.Email.Username = v
	}
	if v := os.Getenv("SMTP_PASS"); v != "" {
		cfg.Email.Password = v
	}
}

func applyDefaults(cfg *Config) {
	// Server defaults.
	if cfg.Server.CheckInterval == 0 {
		cfg.Server.CheckInterval = 10 * time.Second
	}
	if cfg.Server.DashboardAddr == "" {
		cfg.Server.DashboardAddr = ":9090"
	}

	// Threshold defaults (from CLAUDE.md spec).
	if cfg.Thresholds.CPU.Warning == 0 {
		cfg.Thresholds.CPU.Warning = 70
	}
	if cfg.Thresholds.CPU.Critical == 0 {
		cfg.Thresholds.CPU.Critical = 90
	}
	if cfg.Thresholds.CPU.WarningDuration == 0 {
		cfg.Thresholds.CPU.WarningDuration = 5 * time.Minute
	}
	if cfg.Thresholds.CPU.CriticalDuration == 0 {
		cfg.Thresholds.CPU.CriticalDuration = 3 * time.Minute
	}
	if cfg.Thresholds.Memory.Warning == 0 {
		cfg.Thresholds.Memory.Warning = 80
	}
	if cfg.Thresholds.Memory.Critical == 0 {
		cfg.Thresholds.Memory.Critical = 90
	}
	if cfg.Thresholds.Disk.Warning == 0 {
		cfg.Thresholds.Disk.Warning = 80
	}
	if cfg.Thresholds.Disk.Critical == 0 {
		cfg.Thresholds.Disk.Critical = 90
	}
	if cfg.Thresholds.Disk.Path == "" {
		cfg.Thresholds.Disk.Path = "/"
	}
	if cfg.Thresholds.Inode.Warning == 0 {
		cfg.Thresholds.Inode.Warning = 80
	}
	if cfg.Thresholds.Inode.Critical == 0 {
		cfg.Thresholds.Inode.Critical = 90
	}
	if cfg.Thresholds.Temperature.Warning == 0 {
		cfg.Thresholds.Temperature.Warning = 65
	}
	if cfg.Thresholds.Temperature.Critical == 0 {
		cfg.Thresholds.Temperature.Critical = 80
	}
	if cfg.Thresholds.Load.WarningRatio == 0 {
		cfg.Thresholds.Load.WarningRatio = 0.7
	}
	if cfg.Thresholds.Load.CriticalRatio == 0 {
		cfg.Thresholds.Load.CriticalRatio = 1.0
	}
	if cfg.Thresholds.Swap.Warning == 0 {
		cfg.Thresholds.Swap.Warning = 30
	}
	if cfg.Thresholds.Swap.Critical == 0 {
		cfg.Thresholds.Swap.Critical = 50
	}

	// Security defaults.
	if cfg.Security.SSHFailThreshold == 0 {
		cfg.Security.SSHFailThreshold = 10
	}
	if cfg.Security.SSHFailWindow == 0 {
		cfg.Security.SSHFailWindow = 5 * time.Minute
	}
	if cfg.Security.UFWBlockThreshold == 0 {
		cfg.Security.UFWBlockThreshold = 100
	}
	if cfg.Security.UFWBlockWindow == 0 {
		cfg.Security.UFWBlockWindow = 5 * time.Minute
	}

	// Alert defaults.
	if cfg.Alerts.MaxHistory == 0 {
		cfg.Alerts.MaxHistory = 100
	}
	if cfg.Alerts.Debounce.Warning == 0 {
		cfg.Alerts.Debounce.Warning = 30 * time.Minute
	}
	if cfg.Alerts.Debounce.Critical == 0 {
		cfg.Alerts.Debounce.Critical = 10 * time.Minute
	}
	if cfg.Alerts.Debounce.Security == 0 {
		cfg.Alerts.Debounce.Security = 5 * time.Minute
	}

	// Email defaults.
	if cfg.Email.SMTPPort == 0 {
		cfg.Email.SMTPPort = 587
	}
}

func validate(cfg *Config) error {
	checks := []struct {
		name     string
		warning  float64
		critical float64
	}{
		{"cpu", cfg.Thresholds.CPU.Warning, cfg.Thresholds.CPU.Critical},
		{"memory", cfg.Thresholds.Memory.Warning, cfg.Thresholds.Memory.Critical},
		{"disk", cfg.Thresholds.Disk.Warning, cfg.Thresholds.Disk.Critical},
		{"inode", cfg.Thresholds.Inode.Warning, cfg.Thresholds.Inode.Critical},
		{"temperature", cfg.Thresholds.Temperature.Warning, cfg.Thresholds.Temperature.Critical},
		{"swap", cfg.Thresholds.Swap.Warning, cfg.Thresholds.Swap.Critical},
	}
	for _, c := range checks {
		if c.warning >= c.critical {
			return fmt.Errorf("%s warning (%.1f) must be less than critical (%.1f)", c.name, c.warning, c.critical)
		}
	}
	if cfg.Thresholds.Load.WarningRatio >= cfg.Thresholds.Load.CriticalRatio {
		return fmt.Errorf("load warning_ratio (%.2f) must be less than critical_ratio (%.2f)",
			cfg.Thresholds.Load.WarningRatio, cfg.Thresholds.Load.CriticalRatio)
	}
	if cfg.Thresholds.CPU.WarningDuration > 0 && cfg.Thresholds.CPU.CriticalDuration > 0 &&
		cfg.Thresholds.CPU.CriticalDuration > cfg.Thresholds.CPU.WarningDuration {
		return fmt.Errorf("cpu critical_duration (%s) must be <= warning_duration (%s)",
			cfg.Thresholds.CPU.CriticalDuration, cfg.Thresholds.CPU.WarningDuration)
	}
	return nil
}
