package scheduler

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"sort"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/shirou/gopsutil/v4/process"

	"github.com/jiin/picky/internal/alert"
	"github.com/jiin/picky/internal/collector"
)

// ReportData holds all data for the daily report.
type ReportData struct {
	Hostname     string
	GeneratedAt  string
	Metrics      []metricRow
	TopProcesses []processRow
	AlertSummary []alertRow
	AlertCounts  map[string]int
}

type metricRow struct {
	Name  string
	Value string
}

type processRow struct {
	PID  int32
	Name string
	CPU  string
	Mem  string
}

type alertRow struct {
	Time     string
	Severity string
	Metric   string
	Message  string
}

// ReportGenerator generates daily HTML report emails.
type ReportGenerator struct {
	hostname string
	engine   *alert.Engine
	notifier alert.Notifier
}

func NewReportGenerator(hostname string, engine *alert.Engine, notifier alert.Notifier) *ReportGenerator {
	return &ReportGenerator{
		hostname: hostname,
		engine:   engine,
		notifier: notifier,
	}
}

// Generate creates and sends the daily report.
func (r *ReportGenerator) Generate(ctx context.Context) {
	data := r.collectReportData(ctx)

	body, err := renderReport(data)
	if err != nil {
		log.Error().Err(err).Msg("failed to render daily report")
		return
	}

	if r.notifier != nil {
		if sender, ok := r.notifier.(ReportSender); ok {
			if err := sender.SendReport(
				fmt.Sprintf("[Daily Report] %s - %s", r.hostname, data.GeneratedAt),
				body,
			); err != nil {
				log.Error().Err(err).Msg("failed to send daily report")
			}
		} else {
			// Fallback: send as regular INFO alert.
			event := alert.AlertEvent{
				Metric:    "daily_report",
				Severity:  alert.INFO,
				Message:   fmt.Sprintf("Daily Report - %s", data.GeneratedAt),
				Timestamp: time.Now(),
			}
			if err := r.notifier.Send(event); err != nil {
				log.Error().Err(err).Msg("failed to send daily report alert")
			}
		}
	}

	log.Info().Msg("daily report sent")
}

// ReportSender is an optional interface for notifiers that support custom report emails.
type ReportSender interface {
	SendReport(subject, htmlBody string) error
}

func (r *ReportGenerator) collectReportData(ctx context.Context) ReportData {
	now := time.Now()
	data := ReportData{
		Hostname:    r.hostname,
		GeneratedAt: now.Format("2006-01-02 15:04:05"),
		AlertCounts: make(map[string]int),
	}

	// System metrics.
	metrics := r.engine.LatestMetrics()
	metricOrder := []string{"cpu_usage", "memory_usage", "disk_usage", "swap_usage", "cpu_temp", "load_1m", "inode_usage"}
	for _, name := range metricOrder {
		if m, ok := metrics[name]; ok {
			data.Metrics = append(data.Metrics, metricRow{
				Name:  formatMetricName(name),
				Value: formatMetricValue(m),
			})
		}
	}

	// Top processes by CPU.
	data.TopProcesses = getTopProcesses(ctx, 10)

	// Alert history summary.
	history := r.engine.AlertHistory()
	for _, h := range history {
		data.AlertCounts[h.Severity.String()]++
		data.AlertSummary = append(data.AlertSummary, alertRow{
			Time:     h.Timestamp.Format("15:04:05"),
			Severity: h.Severity.String(),
			Metric:   h.Metric,
			Message:  h.Message,
		})
	}

	// Show most recent 20 alerts.
	if len(data.AlertSummary) > 20 {
		data.AlertSummary = data.AlertSummary[len(data.AlertSummary)-20:]
	}

	return data
}

func getTopProcesses(ctx context.Context, n int) []processRow {
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil
	}

	type procInfo struct {
		pid  int32
		name string
		cpu  float64
		mem  float32
	}

	var infos []procInfo
	for _, p := range procs {
		cpu, err := p.CPUPercentWithContext(ctx)
		if err != nil {
			continue
		}
		mem, err := p.MemoryPercentWithContext(ctx)
		if err != nil {
			continue
		}
		name, _ := p.NameWithContext(ctx)
		infos = append(infos, procInfo{pid: p.Pid, name: name, cpu: cpu, mem: mem})
	}

	sort.Slice(infos, func(i, j int) bool {
		return infos[i].cpu > infos[j].cpu
	})

	if len(infos) > n {
		infos = infos[:n]
	}

	var rows []processRow
	for _, info := range infos {
		rows = append(rows, processRow{
			PID:  info.pid,
			Name: info.name,
			CPU:  fmt.Sprintf("%.1f%%", info.cpu),
			Mem:  fmt.Sprintf("%.1f%%", info.mem),
		})
	}
	return rows
}

func formatMetricName(name string) string {
	names := map[string]string{
		"cpu_usage":    "CPU Usage",
		"memory_usage": "Memory Usage",
		"disk_usage":   "Disk Usage",
		"swap_usage":   "Swap Usage",
		"cpu_temp":     "CPU Temperature",
		"load_1m":      "Load Average (1m)",
		"inode_usage":  "Inode Usage",
	}
	if pretty, ok := names[name]; ok {
		return pretty
	}
	return name
}

func formatMetricValue(m collector.Metric) string {
	if m.Unit == "°C" {
		return fmt.Sprintf("%.1f%s", m.Value, m.Unit)
	}
	if m.Unit == "%" {
		return fmt.Sprintf("%.1f%%", m.Value)
	}
	if m.Unit == "GB" {
		return fmt.Sprintf("%.2f GB", m.Value)
	}
	return fmt.Sprintf("%.2f%s", m.Value, m.Unit)
}

var reportTemplate = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<style>
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 0; padding: 20px; background: #f5f5f5; color: #212529; }
.container { max-width: 700px; margin: 0 auto; background: #fff; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }
.header { padding: 20px 24px; background: #0d6efd; color: #fff; }
.header h1 { margin: 0; font-size: 20px; }
.header p { margin: 4px 0 0; opacity: 0.85; font-size: 13px; }
.section { padding: 20px 24px; border-bottom: 1px solid #e9ecef; }
.section h2 { margin: 0 0 12px; font-size: 16px; color: #495057; }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th { text-align: left; padding: 8px; background: #f8f9fa; border-bottom: 2px solid #dee2e6; font-size: 12px; text-transform: uppercase; color: #6c757d; }
td { padding: 8px; border-bottom: 1px solid #f0f0f0; }
.sev-CRITICAL { color: #dc3545; font-weight: 600; }
.sev-WARNING { color: #fd7e14; font-weight: 600; }
.sev-SECURITY { color: #6f42c1; font-weight: 600; }
.sev-INFO { color: #0d6efd; }
.counts { display: flex; gap: 12px; margin-bottom: 12px; }
.count-badge { padding: 4px 10px; border-radius: 4px; font-size: 13px; font-weight: 600; }
.count-badge.critical { background: #f8d7da; color: #dc3545; }
.count-badge.warning { background: #fff3cd; color: #856404; }
.count-badge.security { background: #e8daef; color: #6f42c1; }
.footer { padding: 16px 24px; background: #f8f9fa; font-size: 12px; color: #6c757d; }
.empty { color: #adb5bd; font-style: italic; }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>Daily Report &mdash; {{.Hostname}}</h1>
    <p>{{.GeneratedAt}}</p>
  </div>

  <div class="section">
    <h2>System Overview</h2>
    {{if .Metrics}}
    <table>
      <tr><th>Metric</th><th>Value</th></tr>
      {{range .Metrics}}<tr><td>{{.Name}}</td><td>{{.Value}}</td></tr>{{end}}
    </table>
    {{else}}<p class="empty">No metrics available</p>{{end}}
  </div>

  <div class="section">
    <h2>Top Processes (by CPU)</h2>
    {{if .TopProcesses}}
    <table>
      <tr><th>PID</th><th>Name</th><th>CPU</th><th>Memory</th></tr>
      {{range .TopProcesses}}<tr><td>{{.PID}}</td><td>{{.Name}}</td><td>{{.CPU}}</td><td>{{.Mem}}</td></tr>{{end}}
    </table>
    {{else}}<p class="empty">No process data available</p>{{end}}
  </div>

  <div class="section">
    <h2>Alert Summary</h2>
    {{if .AlertCounts}}
    <div class="counts">
      {{range $sev, $count := .AlertCounts}}<span class="count-badge {{$sev}}">{{$sev}}: {{$count}}</span>{{end}}
    </div>
    {{end}}
    {{if .AlertSummary}}
    <table>
      <tr><th>Time</th><th>Severity</th><th>Metric</th><th>Message</th></tr>
      {{range .AlertSummary}}<tr>
        <td>{{.Time}}</td>
        <td><span class="sev-{{.Severity}}">{{.Severity}}</span></td>
        <td>{{.Metric}}</td>
        <td>{{.Message}}</td>
      </tr>{{end}}
    </table>
    {{else}}<p class="empty">No alerts in the last 24 hours</p>{{end}}
  </div>

  <div class="footer">Picky Server Monitor &mdash; {{.GeneratedAt}}</div>
</div>
</body>
</html>`))

func renderReport(data ReportData) (string, error) {
	var buf bytes.Buffer
	if err := reportTemplate.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("render report: %w", err)
	}
	return buf.String(), nil
}
