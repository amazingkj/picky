package notifier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/jiin/picky/internal/alert"
	"github.com/jiin/picky/internal/config"
)

const webhookTimeout = 10 * time.Second

// WebhookNotifier sends alerts to Slack, Discord, or Telegram webhooks.
type WebhookNotifier struct {
	cfg      config.WebhookConfig
	hostname string
	client   *http.Client
	warnOnce sync.Once
}

func NewWebhookNotifier(cfg config.WebhookConfig) *WebhookNotifier {
	return &WebhookNotifier{
		cfg:      cfg,
		hostname: "picky",
		client:   &http.Client{Timeout: webhookTimeout},
	}
}

func (w *WebhookNotifier) SetHostname(hostname string) {
	w.hostname = hostname
}

func (w *WebhookNotifier) Send(event alert.AlertEvent) error {
	if w.cfg.URL == "" {
		w.warnOnce.Do(func() {
			log.Warn().Msg("webhook not configured, skipping notifications")
		})
		return nil
	}

	switch w.cfg.Type {
	case "slack":
		return w.sendSlack(event)
	case "discord":
		return w.sendDiscord(event)
	case "telegram":
		return w.sendTelegram(event)
	default:
		return w.sendGeneric(event)
	}
}

// SendReport sends a report as a simple text message.
func (w *WebhookNotifier) SendReport(subject, htmlBody string) error {
	if w.cfg.URL == "" {
		return nil
	}
	event := alert.AlertEvent{
		Metric:    "daily_report",
		Severity:  alert.INFO,
		Message:   subject,
		Timestamp: time.Now(),
	}
	return w.Send(event)
}

func (w *WebhookNotifier) sendSlack(event alert.AlertEvent) error {
	emoji := severityEmoji(event.Severity)
	text := formatAlertText(w.hostname, event, emoji)

	payload := map[string]any{
		"text": text,
	}
	return w.postJSON(payload)
}

func (w *WebhookNotifier) sendDiscord(event alert.AlertEvent) error {
	emoji := severityEmoji(event.Severity)
	text := formatAlertText(w.hostname, event, emoji)

	payload := map[string]any{
		"content": text,
	}
	return w.postJSON(payload)
}

func (w *WebhookNotifier) sendTelegram(event alert.AlertEvent) error {
	emoji := severityEmoji(event.Severity)
	text := formatAlertText(w.hostname, event, emoji)

	payload := map[string]any{
		"chat_id":    w.cfg.ChatID,
		"text":       text,
		"parse_mode": "HTML",
	}
	return w.postJSON(payload)
}

func (w *WebhookNotifier) sendGeneric(event alert.AlertEvent) error {
	payload := map[string]any{
		"hostname":  w.hostname,
		"severity":  event.Severity.String(),
		"metric":    event.Metric,
		"value":     event.Value,
		"threshold": event.Threshold,
		"message":   event.Message,
		"timestamp": event.Timestamp.Format(time.RFC3339),
		"resolved":  event.Resolved,
	}
	return w.postJSON(payload)
}

func (w *WebhookNotifier) postJSON(payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}

	resp, err := w.client.Post(w.cfg.URL, "application/json", bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("webhook request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return nil
}

func severityEmoji(s alert.Severity) string {
	switch s {
	case alert.CRITICAL:
		return "\xF0\x9F\x94\xB4" // red circle
	case alert.WARNING:
		return "\xF0\x9F\x9F\xA1" // yellow circle
	case alert.SECURITY:
		return "\xF0\x9F\x9F\xA3" // purple circle
	case alert.INFO:
		return "\xF0\x9F\x94\xB5" // blue circle
	default:
		return "\xE2\x9A\xAA" // white circle
	}
}

func formatAlertText(hostname string, event alert.AlertEvent, emoji string) string {
	if event.Resolved {
		return fmt.Sprintf("%s [RESOLVED] %s - %s", emoji, hostname, event.Message)
	}
	return fmt.Sprintf("%s [%s] %s - %s", emoji, event.Severity, hostname, event.Message)
}
