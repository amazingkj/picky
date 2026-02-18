package notifier

import (
	"strings"
	"testing"
	"time"

	"github.com/jiin/picky/internal/alert"
	"github.com/jiin/picky/internal/config"
)

func TestBuildSubject_Critical(t *testing.T) {
	event := alert.AlertEvent{
		Metric:   "cpu_usage",
		Severity: alert.CRITICAL,
		Message:  "CPU usage 95.0% (avg over 3m)",
	}

	subject := buildSubject("festivallife", event)
	if !strings.Contains(subject, "[CRITICAL]") {
		t.Errorf("subject missing severity: %q", subject)
	}
	if !strings.Contains(subject, "festivallife") {
		t.Errorf("subject missing hostname: %q", subject)
	}
}

func TestBuildSubject_Resolved(t *testing.T) {
	event := alert.AlertEvent{
		Metric:   "cpu_usage",
		Resolved: true,
	}

	subject := buildSubject("festivallife", event)
	if !strings.Contains(subject, "[RESOLVED]") {
		t.Errorf("subject missing RESOLVED: %q", subject)
	}
}

func TestBuildBody(t *testing.T) {
	event := alert.AlertEvent{
		Metric:    "memory_usage",
		Value:     92.5,
		Threshold: 90,
		Unit:      "%",
		Severity:  alert.CRITICAL,
		Message:   "memory_usage at 92.5% (threshold: 90.0%)",
		Timestamp: time.Date(2026, 2, 15, 10, 0, 0, 0, time.UTC),
	}

	body, err := buildBody("festivallife", event)
	if err != nil {
		t.Fatal(err)
	}

	checks := []string{
		"CRITICAL",
		"memory_usage",
		"92.5%",
		"90.0%",
		"festivallife",
	}
	for _, check := range checks {
		if !strings.Contains(body, check) {
			t.Errorf("body missing %q", check)
		}
	}
}

func TestBuildBody_Resolved(t *testing.T) {
	event := alert.AlertEvent{
		Metric:    "cpu_usage",
		Severity:  alert.INFO,
		Message:   "cpu_usage returned to normal",
		Timestamp: time.Now(),
		Resolved:  true,
	}

	body, err := buildBody("test", event)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(body, "RESOLVED") {
		t.Error("resolved body should contain RESOLVED")
	}
}

func TestBuildMessage(t *testing.T) {
	msg := buildMessage("from@test.com", []string{"to@test.com"}, "Test Subject", "<html>body</html>")

	if !strings.Contains(msg, "From: from@test.com") {
		t.Error("missing From header")
	}
	if !strings.Contains(msg, "To: to@test.com") {
		t.Error("missing To header")
	}
	if !strings.Contains(msg, "Subject: Test Subject") {
		t.Error("missing Subject header")
	}
	if !strings.Contains(msg, "Content-Type: text/html") {
		t.Error("missing Content-Type header")
	}
	if !strings.Contains(msg, "<html>body</html>") {
		t.Error("missing body")
	}
}

func TestSanitizeHeader(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"normal subject", "normal subject"},
		{"inject\r\nBcc: attacker@evil.com", "injectBcc: attacker@evil.com"},
		{"inject\nBcc: attacker@evil.com", "injectBcc: attacker@evil.com"},
		{"inject\rBcc: attacker@evil.com", "injectBcc: attacker@evil.com"},
		{"", ""},
	}

	for _, tt := range tests {
		got := sanitizeHeader(tt.input)
		if got != tt.want {
			t.Errorf("sanitizeHeader(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestBuildMessage_HeaderInjection(t *testing.T) {
	msg := buildMessage(
		"from@test.com",
		[]string{"to@test.com"},
		"Subject\r\nBcc: attacker@evil.com",
		"<html>body</html>",
	)

	// The injected Bcc header should not appear as a separate line.
	lines := strings.Split(msg, "\r\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "Bcc:") {
			t.Errorf("SMTP header injection not prevented: found Bcc header in %q", msg)
		}
	}
}

func TestEmailNotifier_SkipsWhenNotConfigured(t *testing.T) {
	n := NewEmailNotifier(config.EmailConfig{})
	event := alert.AlertEvent{
		Metric:    "test",
		Severity:  alert.WARNING,
		Message:   "test",
		Timestamp: time.Now(),
	}

	// Should not error when credentials are empty.
	if err := n.Send(event); err != nil {
		t.Errorf("expected nil error, got %v", err)
	}
}
