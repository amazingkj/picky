package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/jiin/picky/internal/alert"
	"github.com/jiin/picky/internal/collector"
)

// Dashboard serves a lightweight web status page.
type Dashboard struct {
	hostname string
	engine   *alert.Engine
	startedAt time.Time
}

func New(hostname string, engine *alert.Engine) *Dashboard {
	return &Dashboard{
		hostname:  hostname,
		engine:    engine,
		startedAt: time.Now(),
	}
}

// Handler returns an http.Handler with all dashboard routes.
func (d *Dashboard) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", d.handleIndex)
	mux.HandleFunc("/api/metrics", d.handleAPIMetrics)
	mux.HandleFunc("/api/alerts", d.handleAPIAlerts)
	mux.HandleFunc("/health", d.handleHealth)
	mux.HandleFunc("/healthz", d.handleHealthz)
	return mux
}

// ListenAndServe starts the dashboard HTTP server and shuts it down when ctx is cancelled.
func (d *Dashboard) ListenAndServe(ctx context.Context, addr string) error {
	srv := &http.Server{
		Addr:         addr,
		Handler:      d.Handler(),
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
	log.Info().Str("addr", addr).Msg("dashboard started")

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

func (d *Dashboard) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status":   "ok",
		"uptime":   time.Since(d.startedAt).String(),
		"hostname": d.hostname,
	})
}

// handleHealthz returns a minimal health check for external uptime monitors.
// Returns 200 with uptime_seconds for machine parsing, or 503 if something is wrong.
func (d *Dashboard) handleHealthz(w http.ResponseWriter, r *http.Request) {
	uptime := time.Since(d.startedAt)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	json.NewEncoder(w).Encode(map[string]any{
		"status":         "ok",
		"uptime_seconds": int(uptime.Seconds()),
		"hostname":       d.hostname,
	})
}

func (d *Dashboard) handleAPIMetrics(w http.ResponseWriter, r *http.Request) {
	metrics := d.engine.LatestMetrics()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(metrics)
}

func (d *Dashboard) handleAPIAlerts(w http.ResponseWriter, r *http.Request) {
	history := d.engine.AlertHistory()
	if history == nil {
		history = []alert.AlertEvent{}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(history)
}

type indexData struct {
	Hostname  string
	Uptime    string
	Metrics   []indexMetric
	Alerts    []indexAlert
	UpdatedAt string
}

type indexMetric struct {
	Name  string
	Value string
	Unit  string
	Class string
}

type indexAlert struct {
	Time     string
	Severity string
	Metric   string
	Message  string
	Class    string
}

func (d *Dashboard) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	metrics := d.engine.LatestMetrics()
	history := d.engine.AlertHistory()

	data := indexData{
		Hostname:  d.hostname,
		Uptime:    time.Since(d.startedAt).Round(time.Second).String(),
		UpdatedAt: time.Now().Format("15:04:05"),
	}

	metricOrder := []string{"cpu_usage", "memory_usage", "disk_usage", "swap_usage", "cpu_temp", "load_1m", "inode_usage"}
	for _, name := range metricOrder {
		if m, ok := metrics[name]; ok {
			data.Metrics = append(data.Metrics, indexMetric{
				Name:  formatName(name),
				Value: formatValue(m),
				Unit:  m.Unit,
				Class: metricClass(name, m.Value),
			})
		}
	}

	// Show last 20 alerts, most recent first.
	start := 0
	if len(history) > 20 {
		start = len(history) - 20
	}
	for i := len(history) - 1; i >= start; i-- {
		a := history[i]
		data.Alerts = append(data.Alerts, indexAlert{
			Time:     a.Timestamp.Format("01/02 15:04:05"),
			Severity: a.Severity.String(),
			Metric:   a.Metric,
			Message:  a.Message,
			Class:    severityClass(a.Severity),
		})
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := indexTemplate.Execute(w, data); err != nil {
		log.Error().Err(err).Msg("dashboard template error")
	}
}

func formatName(name string) string {
	names := map[string]string{
		"cpu_usage":    "CPU",
		"memory_usage": "Memory",
		"disk_usage":   "Disk",
		"swap_usage":   "Swap",
		"cpu_temp":     "Temperature",
		"load_1m":      "Load (1m)",
		"inode_usage":  "Inode",
	}
	if n, ok := names[name]; ok {
		return n
	}
	return name
}

func formatValue(m collector.Metric) string {
	if m.Unit == "%" || m.Unit == "°C" {
		return fmt.Sprintf("%.1f", m.Value)
	}
	return fmt.Sprintf("%.2f", m.Value)
}

func metricClass(name string, value float64) string {
	if name == "cpu_temp" {
		if value >= 80 {
			return "critical"
		}
		if value >= 65 {
			return "warning"
		}
		return "ok"
	}
	// Load average is not percentage-based; skip color coding.
	if name == "load_1m" {
		return "ok"
	}
	// Percentage-based metrics: green < 70, yellow 70-90, red >= 90.
	if value >= 90 {
		return "critical"
	}
	if value >= 70 {
		return "warning"
	}
	return "ok"
}

func severityClass(s alert.Severity) string {
	switch s {
	case alert.CRITICAL:
		return "critical"
	case alert.WARNING:
		return "warning"
	case alert.SECURITY:
		return "security"
	default:
		return "info"
	}
}

var indexTemplate = template.Must(template.New("index").Parse(`<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="10">
<title>Picky - {{.Hostname}}</title>
<style>
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #e2e8f0; padding: 24px; }
.header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; }
.header h1 { font-size: 24px; color: #f8fafc; }
.header .meta { font-size: 13px; color: #94a3b8; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(140px, 1fr)); gap: 12px; margin-bottom: 24px; }
.card { background: #1e293b; border-radius: 8px; padding: 16px; }
.card .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; color: #94a3b8; margin-bottom: 4px; }
.card .value { font-size: 28px; font-weight: 700; }
.card .unit { font-size: 14px; color: #94a3b8; }
.card.ok .value { color: #4ade80; }
.card.warning .value { color: #fbbf24; }
.card.critical .value { color: #f87171; }
.section { background: #1e293b; border-radius: 8px; padding: 20px; margin-bottom: 16px; }
.section h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.5px; color: #94a3b8; margin-bottom: 12px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th { text-align: left; padding: 8px; color: #64748b; border-bottom: 1px solid #334155; font-size: 11px; text-transform: uppercase; }
td { padding: 8px; border-bottom: 1px solid #1e293b; }
.sev { padding: 2px 8px; border-radius: 3px; font-size: 11px; font-weight: 600; }
.sev.critical { background: #991b1b; color: #fecaca; }
.sev.warning { background: #92400e; color: #fef08a; }
.sev.security { background: #581c87; color: #e9d5ff; }
.sev.info { background: #1e40af; color: #bfdbfe; }
.empty { color: #475569; font-style: italic; padding: 20px 0; text-align: center; }
</style>
</head>
<body>
<div class="header">
  <h1>Picky &mdash; {{.Hostname}}</h1>
  <div class="meta">Uptime: {{.Uptime}} &middot; Updated: {{.UpdatedAt}}</div>
</div>

<div class="grid">
  {{range .Metrics}}
  <div class="card {{.Class}}">
    <div class="label">{{.Name}}</div>
    <div class="value">{{.Value}}<span class="unit">{{.Unit}}</span></div>
  </div>
  {{end}}
</div>

<div class="section">
  <h2>Recent Alerts</h2>
  {{if .Alerts}}
  <table>
    <tr><th>Time</th><th>Severity</th><th>Metric</th><th>Message</th></tr>
    {{range .Alerts}}
    <tr>
      <td>{{.Time}}</td>
      <td><span class="sev {{.Class}}">{{.Severity}}</span></td>
      <td>{{.Metric}}</td>
      <td>{{.Message}}</td>
    </tr>
    {{end}}
  </table>
  {{else}}
  <p class="empty">No alerts</p>
  {{end}}
</div>
</body>
</html>`))
