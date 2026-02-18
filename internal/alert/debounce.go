package alert

import (
	"sync"
	"time"
)

type debounceEntry struct {
	severity Severity
	lastSent time.Time
}

type Debouncer struct {
	mu       sync.Mutex
	entries  map[string]*debounceEntry
	cooldown map[Severity]time.Duration
	history  []AlertEvent
	maxHist  int
}

func NewDebouncer(warningCooldown, criticalCooldown, securityCooldown time.Duration, maxHistory int) *Debouncer {
	return &Debouncer{
		entries: make(map[string]*debounceEntry),
		cooldown: map[Severity]time.Duration{
			WARNING:  warningCooldown,
			CRITICAL: criticalCooldown,
			SECURITY: securityCooldown,
		},
		maxHist: maxHistory,
	}
}

// ShouldSend returns true if this alert should be sent.
func (d *Debouncer) ShouldSend(event AlertEvent) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	key := event.Metric
	now := event.Timestamp
	entry, exists := d.entries[key]

	// Resolved alerts always send once, then clear the entry.
	if event.Resolved {
		if exists {
			delete(d.entries, key)
			d.addHistory(event)
			return true
		}
		return false
	}

	if !exists {
		d.entries[key] = &debounceEntry{severity: event.Severity, lastSent: now}
		d.addHistory(event)
		return true
	}

	// Severity escalation: send immediately.
	if event.Severity > entry.severity {
		entry.severity = event.Severity
		entry.lastSent = now
		d.addHistory(event)
		return true
	}

	// Track current severity so de-escalation (CRITICAL→WARNING) is reflected.
	// This ensures a later re-escalation (WARNING→CRITICAL) is detected.
	entry.severity = event.Severity

	// Same or lower severity: respect cooldown.
	cd, ok := d.cooldown[event.Severity]
	if !ok {
		cd = 30 * time.Minute
	}
	if now.Sub(entry.lastSent) >= cd {
		entry.lastSent = now
		d.addHistory(event)
		return true
	}

	return false
}

func (d *Debouncer) addHistory(event AlertEvent) {
	d.history = append(d.history, event)
	if len(d.history) > d.maxHist {
		n := copy(d.history, d.history[len(d.history)-d.maxHist:])
		d.history = d.history[:n]
	}
}

func (d *Debouncer) History() []AlertEvent {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]AlertEvent, len(d.history))
	copy(out, d.history)
	return out
}
