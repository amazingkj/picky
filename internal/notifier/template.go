package notifier

import (
	"bytes"
	"fmt"
	"html/template"
	"time"

	"github.com/jiin/picky/internal/alert"
)

var alertTemplate = template.Must(template.New("alert").Parse(`<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<style>
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 0; padding: 20px; background: #f5f5f5; }
.container { max-width: 600px; margin: 0 auto; background: #fff; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }
.header { padding: 20px 24px; color: #fff; font-size: 18px; font-weight: 600; }
.header.CRITICAL { background: #dc3545; }
.header.WARNING { background: #fd7e14; }
.header.SECURITY { background: #6f42c1; }
.header.INFO { background: #0d6efd; }
.header.RESOLVED { background: #198754; }
.body { padding: 24px; }
.field { margin-bottom: 16px; }
.label { font-size: 12px; color: #6c757d; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 4px; }
.value { font-size: 16px; color: #212529; }
.value.highlight { font-size: 24px; font-weight: 700; }
.footer { padding: 16px 24px; background: #f8f9fa; font-size: 12px; color: #6c757d; border-top: 1px solid #e9ecef; }
</style>
</head>
<body>
<div class="container">
  <div class="header {{.HeaderClass}}">{{.HeaderText}}</div>
  <div class="body">
    <div class="field">
      <div class="label">Metric</div>
      <div class="value">{{.Metric}}</div>
    </div>
    {{if not .Resolved}}
    <div class="field">
      <div class="label">Current Value</div>
      <div class="value highlight">{{.CurrentValue}}</div>
    </div>
    <div class="field">
      <div class="label">Threshold</div>
      <div class="value">{{.ThresholdValue}}</div>
    </div>
    {{end}}
    <div class="field">
      <div class="label">Message</div>
      <div class="value">{{.Message}}</div>
    </div>
    <div class="field">
      <div class="label">Time</div>
      <div class="value">{{.Time}}</div>
    </div>
    <div class="field">
      <div class="label">Hostname</div>
      <div class="value">{{.Hostname}}</div>
    </div>
  </div>
  <div class="footer">
    Picky Server Monitor &mdash; {{.Time}}
  </div>
</div>
</body>
</html>`))

type templateData struct {
	HeaderClass    string
	HeaderText     string
	Metric         string
	CurrentValue   string
	ThresholdValue string
	Message        string
	Time           string
	Hostname       string
	Resolved       bool
}

func buildSubject(hostname string, event alert.AlertEvent) string {
	if event.Resolved {
		return fmt.Sprintf("[RESOLVED] %s - %s", hostname, event.Metric)
	}
	return fmt.Sprintf("[%s] %s - %s", event.Severity, hostname, event.Message)
}

func buildBody(hostname string, event alert.AlertEvent) (string, error) {
	headerClass := event.Severity.String()
	headerText := fmt.Sprintf("[%s] Alert", event.Severity)
	if event.Resolved {
		headerClass = "RESOLVED"
		headerText = "[RESOLVED] Alert"
	}

	data := templateData{
		HeaderClass:    headerClass,
		HeaderText:     headerText,
		Metric:         event.Metric,
		CurrentValue:   fmt.Sprintf("%.1f%s", event.Value, event.Unit),
		ThresholdValue: fmt.Sprintf("%.1f%s", event.Threshold, event.Unit),
		Message:        event.Message,
		Time:           event.Timestamp.Format(time.RFC3339),
		Hostname:       hostname,
		Resolved:       event.Resolved,
	}

	var buf bytes.Buffer
	if err := alertTemplate.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("render template: %w", err)
	}
	return buf.String(), nil
}
