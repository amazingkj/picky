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

func TestDebouncer_DeescalationAllowsReescalation(t *testing.T) {
	d := NewDebouncer(30*time.Minute, 10*time.Minute, 5*time.Minute, 100)
	now := time.Now()

	// 1. Initial WARNING → sends.
	e1 := AlertEvent{Metric: "cpu_usage", Severity: WARNING, Timestamp: now}
	if !d.ShouldSend(e1) {
		t.Fatal("first WARNING should send")
	}

	// 2. Escalate to CRITICAL → sends immediately.
	e2 := AlertEvent{Metric: "cpu_usage", Severity: CRITICAL, Timestamp: now.Add(time.Second)}
	if !d.ShouldSend(e2) {
		t.Fatal("escalation to CRITICAL should send")
	}

	// 3. De-escalate to WARNING (within cooldown) → blocked but updates internal severity.
	e3 := AlertEvent{Metric: "cpu_usage", Severity: WARNING, Timestamp: now.Add(2 * time.Second)}
	if d.ShouldSend(e3) {
		t.Error("de-escalation within cooldown should be blocked")
	}

	// 4. Re-escalate to CRITICAL → should send as new escalation.
	e4 := AlertEvent{Metric: "cpu_usage", Severity: CRITICAL, Timestamp: now.Add(3 * time.Second)}
	if !d.ShouldSend(e4) {
		t.Error("re-escalation to CRITICAL should send (severity was tracked back to WARNING)")
	}
}

func TestDebouncer_DeescalationCooldownUsesCurrent(t *testing.T) {
	d := NewDebouncer(30*time.Minute, 10*time.Minute, 5*time.Minute, 100)
	now := time.Now()

	// CRITICAL alert.
	e1 := AlertEvent{Metric: "cpu_usage", Severity: CRITICAL, Timestamp: now}
	d.ShouldSend(e1)

	// De-escalate to WARNING after CRITICAL cooldown (10m) but before WARNING cooldown (30m).
	// The WARNING should still be blocked because its own cooldown hasn't expired.
	e2 := AlertEvent{Metric: "cpu_usage", Severity: WARNING, Timestamp: now.Add(11 * time.Minute)}
	if d.ShouldSend(e2) {
		t.Error("WARNING within its own cooldown should be blocked even after de-escalation")
	}

	// After WARNING cooldown (30m) → sends.
	e3 := AlertEvent{Metric: "cpu_usage", Severity: WARNING, Timestamp: now.Add(31 * time.Minute)}
	if !d.ShouldSend(e3) {
		t.Error("WARNING after cooldown should send")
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
