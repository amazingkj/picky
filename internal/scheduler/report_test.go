package scheduler

import (
	"testing"

	"github.com/jiin/picky/internal/collector"
)

func TestFormatMetricName(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"cpu_usage", "CPU Usage"},
		{"memory_usage", "Memory Usage"},
		{"disk_usage", "Disk Usage"},
		{"cpu_temp", "CPU Temperature"},
		{"load_1m", "Load Average (1m)"},
		{"unknown_metric", "unknown_metric"},
	}
	for _, tt := range tests {
		got := formatMetricName(tt.input)
		if got != tt.want {
			t.Errorf("formatMetricName(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestFormatMetricValue(t *testing.T) {
	tests := []struct {
		metric collector.Metric
		want   string
	}{
		{collector.Metric{Value: 45.6, Unit: "%"}, "45.6%"},
		{collector.Metric{Value: 72.3, Unit: "°C"}, "72.3°C"},
		{collector.Metric{Value: 50.12, Unit: "GB"}, "50.12 GB"},
		{collector.Metric{Value: 1.23, Unit: ""}, "1.23"},
	}
	for _, tt := range tests {
		got := formatMetricValue(tt.metric)
		if got != tt.want {
			t.Errorf("formatMetricValue(%+v) = %q, want %q", tt.metric, got, tt.want)
		}
	}
}

func TestRenderReport(t *testing.T) {
	data := ReportData{
		Hostname:    "testhost",
		GeneratedAt: "2026-02-15 09:00:00",
		Metrics: []metricRow{
			{Name: "CPU Usage", Value: "45.6%"},
			{Name: "Memory Usage", Value: "72.3%"},
		},
		TopProcesses: []processRow{
			{PID: 1234, Name: "test-proc", CPU: "12.3%", Mem: "4.5%"},
		},
		AlertSummary: []alertRow{
			{Time: "08:30:00", Severity: "WARNING", Metric: "cpu_usage", Message: "test alert"},
		},
		AlertCounts: map[string]int{"WARNING": 1},
	}

	html, err := renderReport(data)
	if err != nil {
		t.Fatalf("renderReport error: %v", err)
	}

	// Verify key content is present.
	checks := []string{
		"testhost",
		"2026-02-15 09:00:00",
		"CPU Usage",
		"45.6%",
		"test-proc",
		"12.3%",
		"test alert",
		"WARNING",
	}
	for _, check := range checks {
		if !containsStr(html, check) {
			t.Errorf("rendered report missing %q", check)
		}
	}
}

func TestRenderReport_Empty(t *testing.T) {
	data := ReportData{
		Hostname:    "empty-host",
		GeneratedAt: "2026-02-15 09:00:00",
		AlertCounts: make(map[string]int),
	}

	html, err := renderReport(data)
	if err != nil {
		t.Fatalf("renderReport error: %v", err)
	}

	if !containsStr(html, "empty-host") {
		t.Error("rendered report missing hostname")
	}
	if !containsStr(html, "No metrics available") {
		t.Error("rendered report missing empty metrics message")
	}
}

func containsStr(s, substr string) bool {
	return len(s) > 0 && len(substr) > 0 && (len(s) >= len(substr)) && (s == substr || len(s) > len(substr) && findStr(s, substr))
}

func findStr(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
