package scheduler

import (
	"strings"
	"testing"

	"github.com/jiin/picky/internal/collector"
)

func TestMetricDisplayName(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"cpu_usage", "CPU"},
		{"memory_usage", "Memory"},
		{"disk_usage", "Disk"},
		{"cpu_temp", "Temperature"},
		{"load_1m", "Load (1m)"},
		{"unknown_metric", "unknown_metric"},
	}
	for _, tt := range tests {
		got := collector.MetricDisplayName(tt.input)
		if got != tt.want {
			t.Errorf("MetricDisplayName(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestFormatMetricValue(t *testing.T) {
	tests := []struct {
		metric collector.Metric
		want   string
	}{
		{collector.Metric{Value: 45.6, Unit: "%"}, "45.6"},
		{collector.Metric{Value: 72.3, Unit: "°C"}, "72.3"},
		{collector.Metric{Value: 50.12, Unit: "GB"}, "50.12 GB"},
		{collector.Metric{Value: 1.23, Unit: ""}, "1.23"},
	}
	for _, tt := range tests {
		got := collector.FormatMetricValue(tt.metric)
		if got != tt.want {
			t.Errorf("FormatMetricValue(%+v) = %q, want %q", tt.metric, got, tt.want)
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
		if !strings.Contains(html, check) {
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

	if !strings.Contains(html, "empty-host") {
		t.Error("rendered report missing hostname")
	}
	if !strings.Contains(html, "No metrics available") {
		t.Error("rendered report missing empty metrics message")
	}
}
