package alert

import (
	"sync"
	"testing"
	"time"

	"github.com/jiin/picky/internal/collector"
	"github.com/jiin/picky/internal/config"
)

type mockNotifier struct {
	mu     sync.Mutex
	events []AlertEvent
}

func (m *mockNotifier) Send(event AlertEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, event)
	return nil
}

func (m *mockNotifier) getEvents() []AlertEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]AlertEvent, len(m.events))
	copy(out, m.events)
	return out
}

func newTestEngine(n *mockNotifier) *Engine {
	thresholds := config.ThresholdsConfig{
		CPU:         config.CPUThreshold{Warning: 70, Critical: 90, WarningDuration: 2 * time.Minute, CriticalDuration: time.Minute},
		Memory:      config.PercentThreshold{Warning: 80, Critical: 90},
		Disk:        config.DiskThreshold{Warning: 80, Critical: 90, Path: "/"},
		Temperature: config.TemperatureThreshold{Warning: 65, Critical: 80},
		Load:        config.LoadThreshold{WarningRatio: 0.7, CriticalRatio: 1.0},
		Swap:        config.PercentThreshold{Warning: 30, Critical: 50},
	}
	alertsCfg := config.AlertsConfig{
		Debounce: config.DebounceConfig{
			Warning:  30 * time.Minute,
			Critical: 10 * time.Minute,
			Security: 5 * time.Minute,
		},
		MaxHistory: 100,
	}
	return NewEngine(thresholds, alertsCfg, n)
}

func TestEngine_MemoryWarning(t *testing.T) {
	n := &mockNotifier{}
	e := newTestEngine(n)

	now := time.Now()
	e.Evaluate([]collector.Metric{
		{Name: "memory_usage", Value: 85, Unit: "%", Timestamp: now},
	})

	events := n.getEvents()
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].Severity != WARNING {
		t.Errorf("severity = %v, want WARNING", events[0].Severity)
	}
}

func TestEngine_MemoryCritical(t *testing.T) {
	n := &mockNotifier{}
	e := newTestEngine(n)

	now := time.Now()
	e.Evaluate([]collector.Metric{
		{Name: "memory_usage", Value: 95, Unit: "%", Timestamp: now},
	})

	events := n.getEvents()
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].Severity != CRITICAL {
		t.Errorf("severity = %v, want CRITICAL", events[0].Severity)
	}
}

func TestEngine_MemoryNormal(t *testing.T) {
	n := &mockNotifier{}
	e := newTestEngine(n)

	now := time.Now()
	e.Evaluate([]collector.Metric{
		{Name: "memory_usage", Value: 50, Unit: "%", Timestamp: now},
	})

	events := n.getEvents()
	if len(events) != 0 {
		t.Fatalf("expected 0 events, got %d", len(events))
	}
}

func TestEngine_CPUNeedsDuration(t *testing.T) {
	n := &mockNotifier{}
	e := newTestEngine(n)

	// A single high reading shouldn't trigger because the duration threshold
	// (1 minute) hasn't been met.
	now := time.Now()
	e.Evaluate([]collector.Metric{
		{Name: "cpu_usage", Value: 95, Unit: "%", Timestamp: now},
	})

	events := n.getEvents()
	if len(events) != 0 {
		t.Fatalf("expected 0 events for short duration, got %d", len(events))
	}
}

func TestEngine_CPUTriggersAfterDuration(t *testing.T) {
	n := &mockNotifier{}
	e := newTestEngine(n)

	// Simulate sustained CPU usage over the duration threshold.
	start := time.Now().Add(-2 * time.Minute)
	for i := 0; i < 13; i++ {
		ts := start.Add(time.Duration(i) * 10 * time.Second)
		e.Evaluate([]collector.Metric{
			{Name: "cpu_usage", Value: 95, Unit: "%", Timestamp: ts},
		})
	}

	events := n.getEvents()
	if len(events) == 0 {
		t.Fatal("expected at least 1 CPU alert after sustained usage")
	}
	if events[0].Severity != CRITICAL {
		t.Errorf("severity = %v, want CRITICAL", events[0].Severity)
	}
}

func TestEngine_ResolvedAlert(t *testing.T) {
	n := &mockNotifier{}
	e := newTestEngine(n)

	now := time.Now()
	// Trigger a warning.
	e.Evaluate([]collector.Metric{
		{Name: "memory_usage", Value: 85, Unit: "%", Timestamp: now},
	})
	// Then return to normal.
	e.Evaluate([]collector.Metric{
		{Name: "memory_usage", Value: 50, Unit: "%", Timestamp: now.Add(time.Second)},
	})

	events := n.getEvents()
	if len(events) != 2 {
		t.Fatalf("expected 2 events (alert + resolved), got %d", len(events))
	}
	if !events[1].Resolved {
		t.Error("expected second event to be resolved")
	}
}

func TestEngine_SeverityEscalation(t *testing.T) {
	n := &mockNotifier{}
	e := newTestEngine(n)

	now := time.Now()
	// Warning first.
	e.Evaluate([]collector.Metric{
		{Name: "disk_usage", Value: 85, Unit: "%", Timestamp: now},
	})
	// Then critical immediately after (within debounce window).
	e.Evaluate([]collector.Metric{
		{Name: "disk_usage", Value: 95, Unit: "%", Timestamp: now.Add(time.Second)},
	})

	events := n.getEvents()
	if len(events) != 2 {
		t.Fatalf("expected 2 events (escalation should bypass debounce), got %d", len(events))
	}
	if events[0].Severity != WARNING {
		t.Errorf("first severity = %v, want WARNING", events[0].Severity)
	}
	if events[1].Severity != CRITICAL {
		t.Errorf("second severity = %v, want CRITICAL", events[1].Severity)
	}
}
