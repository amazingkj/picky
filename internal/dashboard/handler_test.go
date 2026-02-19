package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jiin/picky/internal/alert"
	"github.com/jiin/picky/internal/config"
)

func newTestEngine() *alert.Engine {
	return alert.NewEngine(
		config.ThresholdsConfig{
			CPU:         config.CPUThreshold{Warning: 70, Critical: 90},
			Memory:      config.PercentThreshold{Warning: 80, Critical: 90},
			Disk:        config.DiskThreshold{Warning: 80, Critical: 90, Path: "/"},
			Temperature: config.TemperatureThreshold{Warning: 65, Critical: 80},
			Load:        config.LoadThreshold{WarningRatio: 0.7, CriticalRatio: 1.0},
			Swap:        config.PercentThreshold{Warning: 30, Critical: 50},
		},
		config.AlertsConfig{
			Debounce:   config.DebounceConfig{},
			MaxHistory: 100,
		},
		nil,
	)
}

func testThresholds() config.ThresholdsConfig {
	return config.ThresholdsConfig{
		CPU:         config.CPUThreshold{Warning: 70, Critical: 90},
		Memory:      config.PercentThreshold{Warning: 80, Critical: 90},
		Disk:        config.DiskThreshold{Warning: 80, Critical: 90, Path: "/"},
		Temperature: config.TemperatureThreshold{Warning: 65, Critical: 80},
		Load:        config.LoadThreshold{WarningRatio: 0.7, CriticalRatio: 1.0},
		Swap:        config.PercentThreshold{Warning: 30, Critical: 50},
	}
}

func TestHealthEndpoint(t *testing.T) {
	engine := newTestEngine()
	dash := New("testhost", engine, testThresholds(), nil, nil)

	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()

	dash.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("health returned status %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]any
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode health response: %v", err)
	}

	if body["status"] != "ok" {
		t.Errorf("health status = %v, want ok", body["status"])
	}
	if body["hostname"] != "testhost" {
		t.Errorf("health hostname = %v, want testhost", body["hostname"])
	}
	if _, ok := body["uptime"]; !ok {
		t.Error("health response missing uptime")
	}
}

func TestAPIMetricsEndpoint(t *testing.T) {
	engine := newTestEngine()
	dash := New("testhost", engine, testThresholds(), nil, nil)

	req := httptest.NewRequest("GET", "/api/metrics", nil)
	w := httptest.NewRecorder()

	dash.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("/api/metrics returned status %d, want %d", w.Code, http.StatusOK)
	}

	contentType := w.Header().Get("Content-Type")
	if contentType != "application/json" {
		t.Errorf("content-type = %q, want application/json", contentType)
	}

	var body map[string]any
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode metrics response: %v", err)
	}
}

func TestAPIAlertsEndpoint(t *testing.T) {
	engine := newTestEngine()
	dash := New("testhost", engine, testThresholds(), nil, nil)

	req := httptest.NewRequest("GET", "/api/alerts", nil)
	w := httptest.NewRecorder()

	dash.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("/api/alerts returned status %d, want %d", w.Code, http.StatusOK)
	}

	contentType := w.Header().Get("Content-Type")
	if contentType != "application/json" {
		t.Errorf("content-type = %q, want application/json", contentType)
	}
}

func TestAPIContainersEndpoint(t *testing.T) {
	engine := newTestEngine()
	// nil dockerScanner should return empty array.
	dash := New("testhost", engine, testThresholds(), nil, nil)

	req := httptest.NewRequest("GET", "/api/containers", nil)
	w := httptest.NewRecorder()

	dash.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("/api/containers returned status %d, want %d", w.Code, http.StatusOK)
	}

	body := w.Body.String()
	if body != "[]" {
		t.Errorf("/api/containers with nil docker scanner = %q, want []", body)
	}
}

func TestIndexPage(t *testing.T) {
	engine := newTestEngine()
	dash := New("testhost", engine, testThresholds(), nil, nil)

	req := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()

	dash.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("index returned status %d, want %d", w.Code, http.StatusOK)
	}

	contentType := w.Header().Get("Content-Type")
	if !strings.HasPrefix(contentType, "text/html") {
		t.Errorf("content-type = %q, want text/html", contentType)
	}

	body := w.Body.String()
	if !strings.Contains(body, "testhost") {
		t.Error("index page missing hostname")
	}
	if !strings.Contains(body, "Picky") {
		t.Error("index page missing title")
	}
	if !strings.Contains(body, "notif-toggle") {
		t.Error("index page missing notification toggle")
	}
	if !strings.Contains(body, "container-grid") {
		t.Error("index page missing containers section")
	}
	if !strings.Contains(body, "chart-modal") {
		t.Error("index page missing chart modal")
	}
	if !strings.Contains(body, "alert-filter-bar") {
		t.Error("index page missing alert filter bar")
	}
}

func TestIndexPage_NotFound(t *testing.T) {
	engine := newTestEngine()
	dash := New("testhost", engine, testThresholds(), nil, nil)

	req := httptest.NewRequest("GET", "/nonexistent", nil)
	w := httptest.NewRecorder()

	dash.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("nonexistent path returned status %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestMetricClass(t *testing.T) {
	engine := newTestEngine()
	d := New("testhost", engine, testThresholds(), nil, nil)

	tests := []struct {
		name  string
		value float64
		want  string
	}{
		{"cpu_usage", 50, "ok"},
		{"cpu_usage", 75, "warning"},
		{"cpu_usage", 95, "critical"},
		{"cpu_temp", 50, "ok"},
		{"cpu_temp", 70, "warning"},
		{"cpu_temp", 85, "critical"},
		{"load_1m", 0.5, "ok"},
		{"load_1m", 15.0, "ok"}, // load is not percentage-based
	}
	for _, tt := range tests {
		got := d.metricClass(tt.name, tt.value)
		if got != tt.want {
			t.Errorf("metricClass(%q, %.0f) = %q, want %q", tt.name, tt.value, got, tt.want)
		}
	}
}

func TestSeverityClass(t *testing.T) {
	tests := []struct {
		sev  alert.Severity
		want string
	}{
		{alert.CRITICAL, "critical"},
		{alert.WARNING, "warning"},
		{alert.SECURITY, "security"},
		{alert.INFO, "info"},
	}
	for _, tt := range tests {
		got := severityClass(tt.sev)
		if got != tt.want {
			t.Errorf("severityClass(%v) = %q, want %q", tt.sev, got, tt.want)
		}
	}
}
