package alert

import (
	"testing"
	"time"
)

func TestDebouncer_FirstAlertAlwaysSends(t *testing.T) {
	d := NewDebouncer(30*time.Minute, 10*time.Minute, 5*time.Minute, 100)

	event := AlertEvent{
		Metric:    "cpu_usage",
		Severity:  WARNING,
		Timestamp: time.Now(),
	}

	if !d.ShouldSend(event) {
		t.Error("first alert should always send")
	}
}

func TestDebouncer_SameSeverityBlockedWithinCooldown(t *testing.T) {
	d := NewDebouncer(30*time.Minute, 10*time.Minute, 5*time.Minute, 100)
	now := time.Now()

	event := AlertEvent{
		Metric:    "cpu_usage",
		Severity:  WARNING,
		Timestamp: now,
	}
	d.ShouldSend(event)

	event.Timestamp = now.Add(5 * time.Minute)
	if d.ShouldSend(event) {
		t.Error("same severity should be blocked within cooldown")
	}
}

func TestDebouncer_SameSeverityAllowedAfterCooldown(t *testing.T) {
	d := NewDebouncer(30*time.Minute, 10*time.Minute, 5*time.Minute, 100)
	now := time.Now()

	event := AlertEvent{
		Metric:    "cpu_usage",
		Severity:  WARNING,
		Timestamp: now,
	}
	d.ShouldSend(event)

	event.Timestamp = now.Add(31 * time.Minute)
	if !d.ShouldSend(event) {
		t.Error("same severity should be allowed after cooldown")
	}
}

func TestDebouncer_EscalationBypassesCooldown(t *testing.T) {
	d := NewDebouncer(30*time.Minute, 10*time.Minute, 5*time.Minute, 100)
	now := time.Now()

	event := AlertEvent{
		Metric:    "cpu_usage",
		Severity:  WARNING,
		Timestamp: now,
	}
	d.ShouldSend(event)

	event.Severity = CRITICAL
	event.Timestamp = now.Add(time.Second)
	if !d.ShouldSend(event) {
		t.Error("severity escalation should bypass cooldown")
	}
}

func TestDebouncer_ResolvedSendsAndClears(t *testing.T) {
	d := NewDebouncer(30*time.Minute, 10*time.Minute, 5*time.Minute, 100)
	now := time.Now()

	event := AlertEvent{
		Metric:    "cpu_usage",
		Severity:  WARNING,
		Timestamp: now,
	}
	d.ShouldSend(event)

	resolved := AlertEvent{
		Metric:    "cpu_usage",
		Severity:  INFO,
		Timestamp: now.Add(time.Second),
		Resolved:  true,
	}
	if !d.ShouldSend(resolved) {
		t.Error("resolved alert should send")
	}

	// After resolved, a new warning should send (entry was cleared).
	event.Timestamp = now.Add(2 * time.Second)
	if !d.ShouldSend(event) {
		t.Error("alert after resolved should send as new")
	}
}

func TestDebouncer_ResolvedWithoutActiveDoesNotSend(t *testing.T) {
	d := NewDebouncer(30*time.Minute, 10*time.Minute, 5*time.Minute, 100)

	resolved := AlertEvent{
		Metric:    "cpu_usage",
		Severity:  INFO,
		Timestamp: time.Now(),
		Resolved:  true,
	}
	if d.ShouldSend(resolved) {
		t.Error("resolved without prior alert should not send")
	}
}

func TestDebouncer_HistoryLimit(t *testing.T) {
	d := NewDebouncer(0, 0, 0, 5)

	for i := 0; i < 10; i++ {
		event := AlertEvent{
			Metric:    "test",
			Severity:  WARNING,
			Timestamp: time.Now().Add(time.Duration(i) * time.Second),
		}
		d.ShouldSend(event)
	}

	hist := d.History()
	if len(hist) != 5 {
		t.Errorf("history length = %d, want 5", len(hist))
	}
}
