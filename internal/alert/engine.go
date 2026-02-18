package alert

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/process"

	"github.com/jiin/picky/internal/collector"
	"github.com/jiin/picky/internal/config"
)

// movingAverage tracks recent values for duration-based thresholds.
type movingAverage struct {
	mu      sync.Mutex
	samples []timedSample
	window  time.Duration
}

type timedSample struct {
	value float64
	ts    time.Time
}

func newMovingAverage(window time.Duration) *movingAverage {
	return &movingAverage{window: window}
}

func (ma *movingAverage) Add(value float64, ts time.Time) {
	ma.mu.Lock()
	defer ma.mu.Unlock()
	ma.samples = append(ma.samples, timedSample{value: value, ts: ts})
	ma.prune(ts)
}

// Average returns the mean of samples within the window, and how long the
// window has been populated (i.e. time since the oldest sample).
func (ma *movingAverage) Average(now time.Time) (avg float64, duration time.Duration) {
	ma.mu.Lock()
	defer ma.mu.Unlock()
	ma.prune(now)
	if len(ma.samples) == 0 {
		return 0, 0
	}
	var sum float64
	for _, s := range ma.samples {
		sum += s.value
	}
	oldest := ma.samples[0].ts
	return sum / float64(len(ma.samples)), now.Sub(oldest)
}

// SustainedAbove checks if ALL samples within the given duration (looking back from now)
// are at or above the threshold. Returns true only if:
// 1. There is at least one sample within the duration window, AND
// 2. The oldest sample in the full window is at least `dur` old (enough data), AND
// 3. Every sample within the last `dur` is >= threshold.
func (ma *movingAverage) SustainedAbove(now time.Time, threshold float64, dur time.Duration) bool {
	ma.mu.Lock()
	defer ma.mu.Unlock()
	ma.prune(now)
	return ma.sustainedAboveLocked(now, threshold, dur)
}

func (ma *movingAverage) sustainedAboveLocked(now time.Time, threshold float64, dur time.Duration) bool {
	if len(ma.samples) == 0 {
		return false
	}

	// Not enough data collected yet.
	oldest := ma.samples[0].ts
	if now.Sub(oldest) < dur {
		return false
	}

	// Check all samples within the target duration.
	cutoff := now.Add(-dur)
	for _, s := range ma.samples {
		if s.ts.Before(cutoff) {
			continue
		}
		if s.value < threshold {
			return false
		}
	}
	return true
}

func (ma *movingAverage) averageLocked() float64 {
	if len(ma.samples) == 0 {
		return 0
	}
	var sum float64
	for _, s := range ma.samples {
		sum += s.value
	}
	return sum / float64(len(ma.samples))
}

// cpuSnapshot holds the result of a single-lock CPU evaluation.
type cpuSnapshot struct {
	avg              float64
	sustainedCrit    bool
	sustainedWarning bool
}

// AddAndEvaluate adds a sample and evaluates sustained thresholds in a single lock.
// This avoids 4 separate lock acquisitions per CPU tick.
func (ma *movingAverage) AddAndEvaluate(value float64, now time.Time, critThreshold float64, critDur time.Duration, warnThreshold float64, warnDur time.Duration) cpuSnapshot {
	ma.mu.Lock()
	defer ma.mu.Unlock()

	ma.samples = append(ma.samples, timedSample{value: value, ts: now})
	ma.prune(now)

	return cpuSnapshot{
		avg:              ma.averageLocked(),
		sustainedCrit:    ma.sustainedAboveLocked(now, critThreshold, critDur),
		sustainedWarning: ma.sustainedAboveLocked(now, warnThreshold, warnDur),
	}
}

func (ma *movingAverage) prune(now time.Time) {
	cutoff := now.Add(-ma.window)
	i := 0
	for i < len(ma.samples) && ma.samples[i].ts.Before(cutoff) {
		i++
	}
	if i > 0 {
		// Copy to a new slice so the old backing array can be GC'd.
		remaining := len(ma.samples) - i
		newSamples := make([]timedSample, remaining)
		copy(newSamples, ma.samples[i:])
		ma.samples = newSamples
	}
}

// Engine evaluates metrics against thresholds and triggers notifications.
type Engine struct {
	thresholds config.ThresholdsConfig
	debouncer  *Debouncer
	notifier   Notifier
	cpuMA      *movingAverage
	numCPU     int

	// activeAlerts tracks metrics currently in alert state for RESOLVED detection.
	mu           sync.Mutex
	activeAlerts map[string]Severity

	// latestMetrics stores the most recent snapshot for dashboard/report.
	metricsMu     sync.RWMutex
	latestMetrics map[string]collector.Metric
}

func NewEngine(thresholds config.ThresholdsConfig, alertsCfg config.AlertsConfig, n Notifier) *Engine {
	numCPU := detectCPUCount()

	// Moving average window covers the longer of the two durations.
	maWindow := thresholds.CPU.WarningDuration
	if thresholds.CPU.CriticalDuration > maWindow {
		maWindow = thresholds.CPU.CriticalDuration
	}

	return &Engine{
		thresholds: thresholds,
		debouncer: NewDebouncer(
			alertsCfg.Debounce.Warning,
			alertsCfg.Debounce.Critical,
			alertsCfg.Debounce.Security,
			alertsCfg.MaxHistory,
		),
		notifier:      n,
		cpuMA:         newMovingAverage(maWindow),
		numCPU:        numCPU,
		activeAlerts:  make(map[string]Severity),
		latestMetrics: make(map[string]collector.Metric),
	}
}

// detectCPUCount returns the number of logical CPUs visible to the host.
// Uses gopsutil so that HOST_PROC is respected inside containers.
func detectCPUCount() int {
	count, err := cpu.CountsWithContext(context.Background(), true)
	if err != nil || count == 0 {
		return 1
	}
	return count
}

// LatestMetrics returns a snapshot of the most recently collected metrics.
func (e *Engine) LatestMetrics() map[string]collector.Metric {
	e.metricsMu.RLock()
	defer e.metricsMu.RUnlock()
	out := make(map[string]collector.Metric, len(e.latestMetrics))
	for k, v := range e.latestMetrics {
		out[k] = v
	}
	return out
}

// AlertHistory returns the recent alert history from the debouncer.
func (e *Engine) AlertHistory() []AlertEvent {
	return e.debouncer.History()
}

func (e *Engine) Evaluate(metrics []collector.Metric) {
	e.metricsMu.Lock()
	for _, m := range metrics {
		e.latestMetrics[m.Name] = m
	}
	e.metricsMu.Unlock()

	for _, m := range metrics {
		switch m.Name {
		case "cpu_usage":
			e.evaluateCPU(m)
		case "memory_usage":
			e.evaluateSimple(m, e.thresholds.Memory.Warning, e.thresholds.Memory.Critical)
		case "disk_usage":
			e.evaluateSimple(m, e.thresholds.Disk.Warning, e.thresholds.Disk.Critical)
		case "inode_usage":
			e.evaluateSimple(m, e.thresholds.Disk.Warning, e.thresholds.Disk.Critical)
		case "swap_usage":
			e.evaluateSimple(m, e.thresholds.Swap.Warning, e.thresholds.Swap.Critical)
		case "cpu_temp":
			e.evaluateSimple(m, e.thresholds.Temperature.Warning, e.thresholds.Temperature.Critical)
		case "load_1m":
			e.evaluateLoad(m)
		}
	}
}

func (e *Engine) evaluateCPU(m collector.Metric) {
	snap := e.cpuMA.AddAndEvaluate(
		m.Value, m.Timestamp,
		e.thresholds.CPU.Critical, e.thresholds.CPU.CriticalDuration,
		e.thresholds.CPU.Warning, e.thresholds.CPU.WarningDuration,
	)

	var sev Severity
	var threshold float64
	var dur time.Duration

	switch {
	case snap.sustainedCrit:
		sev = CRITICAL
		threshold = e.thresholds.CPU.Critical
		dur = e.thresholds.CPU.CriticalDuration
	case snap.sustainedWarning:
		sev = WARNING
		threshold = e.thresholds.CPU.Warning
		dur = e.thresholds.CPU.WarningDuration
	default:
		e.resolveIfActive(m.Name, m.Timestamp)
		return
	}

	msg := fmt.Sprintf("CPU usage %.1f%% (sustained over %s)", snap.avg, dur.Round(time.Second))

	// Append top process info for critical alerts.
	if sev == CRITICAL {
		if topInfo := getTopProcessInfo(5); topInfo != "" {
			msg += "\nTop processes: " + topInfo
		}
	}

	event := AlertEvent{
		Metric:    m.Name,
		Value:     snap.avg,
		Threshold: threshold,
		Unit:      "%",
		Severity:  sev,
		Message:   msg,
		Timestamp: m.Timestamp,
	}
	e.fire(event)
}

func (e *Engine) evaluateSimple(m collector.Metric, warn, crit float64) {
	var sev Severity
	var threshold float64

	switch {
	case m.Value >= crit:
		sev = CRITICAL
		threshold = crit
	case m.Value >= warn:
		sev = WARNING
		threshold = warn
	default:
		e.resolveIfActive(m.Name, m.Timestamp)
		return
	}

	event := AlertEvent{
		Metric:    m.Name,
		Value:     m.Value,
		Threshold: threshold,
		Unit:      m.Unit,
		Severity:  sev,
		Message:   fmt.Sprintf("%s at %.1f%s (threshold: %.1f%s)", m.Name, m.Value, m.Unit, threshold, m.Unit),
		Timestamp: m.Timestamp,
	}
	e.fire(event)
}

func (e *Engine) evaluateLoad(m collector.Metric) {
	warnThreshold := float64(e.numCPU) * e.thresholds.Load.WarningRatio
	critThreshold := float64(e.numCPU) * e.thresholds.Load.CriticalRatio

	var sev Severity
	var threshold float64

	switch {
	case m.Value >= critThreshold:
		sev = CRITICAL
		threshold = critThreshold
	case m.Value >= warnThreshold:
		sev = WARNING
		threshold = warnThreshold
	default:
		e.resolveIfActive(m.Name, m.Timestamp)
		return
	}

	event := AlertEvent{
		Metric:    m.Name,
		Value:     m.Value,
		Threshold: threshold,
		Unit:      "",
		Severity:  sev,
		Message:   fmt.Sprintf("Load average %.2f (threshold: %.2f, cores: %d)", m.Value, threshold, e.numCPU),
		Timestamp: m.Timestamp,
	}
	e.fire(event)
}

func (e *Engine) fire(event AlertEvent) {
	e.mu.Lock()
	e.activeAlerts[event.Metric] = event.Severity
	e.mu.Unlock()

	if !e.debouncer.ShouldSend(event) {
		return
	}

	log.Warn().
		Str("severity", event.Severity.String()).
		Str("metric", event.Metric).
		Float64("value", event.Value).
		Msg(event.Message)

	if e.notifier != nil {
		if err := e.notifier.Send(event); err != nil {
			log.Error().Err(err).Str("metric", event.Metric).Msg("failed to send alert")
		}
	}
}

// HandleSecurityEvent processes a pre-built alert event from security scanners.
// Unlike metric alerts, security events are stateless and don't track active/resolved state.
func (e *Engine) HandleSecurityEvent(event AlertEvent) {
	if !e.debouncer.ShouldSend(event) {
		return
	}

	log.Warn().
		Str("severity", event.Severity.String()).
		Str("metric", event.Metric).
		Msg(event.Message)

	if e.notifier != nil {
		if err := e.notifier.Send(event); err != nil {
			log.Error().Err(err).Str("metric", event.Metric).Msg("failed to send alert")
		}
	}
}

func (e *Engine) resolveIfActive(metric string, ts time.Time) {
	e.mu.Lock()
	_, active := e.activeAlerts[metric]
	if active {
		delete(e.activeAlerts, metric)
	}
	e.mu.Unlock()

	if !active {
		return
	}

	event := AlertEvent{
		Metric:    metric,
		Severity:  INFO,
		Message:   fmt.Sprintf("%s returned to normal", metric),
		Timestamp: ts,
		Resolved:  true,
	}

	if e.debouncer.ShouldSend(event) {
		log.Info().Str("metric", metric).Msg("alert resolved")
		if e.notifier != nil {
			if err := e.notifier.Send(event); err != nil {
				log.Error().Err(err).Str("metric", metric).Msg("failed to send resolved alert")
			}
		}
	}
}

// getTopProcessInfo returns a short summary of top-N CPU consuming processes.
func getTopProcessInfo(n int) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return ""
	}

	type procInfo struct {
		name string
		cpu  float64
	}

	var infos []procInfo
	for _, p := range procs {
		cpu, err := p.CPUPercentWithContext(ctx)
		if err != nil || cpu == 0 {
			continue
		}
		name, _ := p.NameWithContext(ctx)
		infos = append(infos, procInfo{name: name, cpu: cpu})
	}

	sort.Slice(infos, func(i, j int) bool {
		return infos[i].cpu > infos[j].cpu
	})

	if len(infos) > n {
		infos = infos[:n]
	}

	var parts []string
	for _, info := range infos {
		parts = append(parts, fmt.Sprintf("%s(%.1f%%)", info.name, info.cpu))
	}
	return fmt.Sprintf("[%s]", joinStrings(parts, ", "))
}

func joinStrings(parts []string, sep string) string {
	if len(parts) == 0 {
		return ""
	}
	result := parts[0]
	for _, p := range parts[1:] {
		result += sep + p
	}
	return result
}
