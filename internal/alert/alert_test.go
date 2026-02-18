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

func TestMovingAverage_PruneReleasesMemory(t *testing.T) {
	ma := newMovingAverage(time.Minute)
	start := time.Now()

	// Add 1000 samples over 10 minutes — only the last minute should remain.
	for i := 0; i < 1000; i++ {
		ts := start.Add(time.Duration(i) * 600 * time.Millisecond) // 10 min total
		ma.Add(float64(i), ts)
	}

	now := start.Add(10 * time.Minute)
	ma.Average(now) // triggers prune

	ma.mu.Lock()
	samplesLen := len(ma.samples)
	samplesCap := cap(ma.samples)
	ma.mu.Unlock()

	// After prune, cap should be close to len (new allocation), not 1000.
	if samplesCap > samplesLen*2 {
		t.Errorf("prune did not release memory: len=%d, cap=%d", samplesLen, samplesCap)
	}
}

func TestSustainedAbove_NotEnoughData(t *testing.T) {
	ma := newMovingAverage(5 * time.Minute)
	now := time.Now()

	// Single sample, not enough for 1 minute duration.
	ma.Add(95, now)
	if ma.SustainedAbove(now, 90, time.Minute) {
		t.Error("expected false with insufficient data")
	}
}

func TestSustainedAbove_AllAbove(t *testing.T) {
	ma := newMovingAverage(5 * time.Minute)
	start := time.Now().Add(-2 * time.Minute)

	// Add samples every 10s for 2 minutes, all above 90%.
	for i := 0; i <= 12; i++ {
		ma.Add(95, start.Add(time.Duration(i)*10*time.Second))
	}

	now := start.Add(2 * time.Minute)
	if !ma.SustainedAbove(now, 90, time.Minute) {
		t.Error("expected true when all samples are above threshold")
	}
}

func TestSustainedAbove_DipBelowThreshold(t *testing.T) {
	ma := newMovingAverage(5 * time.Minute)
	start := time.Now().Add(-2 * time.Minute)

	// 90s of high values.
	for i := 0; i < 9; i++ {
		ma.Add(95, start.Add(time.Duration(i)*10*time.Second))
	}
	// One dip below threshold.
	ma.Add(50, start.Add(90*time.Second))
	// Back to high.
	for i := 10; i <= 12; i++ {
		ma.Add(95, start.Add(time.Duration(i)*10*time.Second))
	}

	now := start.Add(2 * time.Minute)
	if ma.SustainedAbove(now, 90, time.Minute) {
		t.Error("expected false when there's a dip below threshold within the duration")
	}
}

func TestEngine_CPUSpikeDoesNotTrigger(t *testing.T) {
	n := &mockNotifier{}
	e := newTestEngine(n)

	// Simulate: 2 minutes of normal CPU, then one spike.
	start := time.Now().Add(-2 * time.Minute)
	for i := 0; i < 12; i++ {
		ts := start.Add(time.Duration(i) * 10 * time.Second)
		e.Evaluate([]collector.Metric{
			{Name: "cpu_usage", Value: 30, Unit: "%", Timestamp: ts},
		})
	}
	// Spike.
	e.Evaluate([]collector.Metric{
		{Name: "cpu_usage", Value: 99, Unit: "%", Timestamp: start.Add(2 * time.Minute)},
	})

	events := n.getEvents()
	if len(events) != 0 {
		t.Fatalf("expected 0 events for brief spike, got %d", len(events))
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
