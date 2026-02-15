package alert

import "time"

type Severity int

const (
	INFO Severity = iota
	WARNING
	CRITICAL
	SECURITY
)

func (s Severity) String() string {
	switch s {
	case INFO:
		return "INFO"
	case WARNING:
		return "WARNING"
	case CRITICAL:
		return "CRITICAL"
	case SECURITY:
		return "SECURITY"
	default:
		return "UNKNOWN"
	}
}

type AlertEvent struct {
	Metric    string
	Value     float64
	Threshold float64
	Unit      string
	Severity  Severity
	Message   string
	Timestamp time.Time
	Resolved  bool
}

type Notifier interface {
	Send(event AlertEvent) error
}
