package security

import (
	"context"
	"time"

	"github.com/jiin/picky/internal/alert"
)

// Finding represents a security issue detected by a scanner.
type Finding struct {
	Scanner   string
	Message   string
	Severity  alert.Severity
	Timestamp time.Time
}

// Scanner is the interface for all security scanners.
type Scanner interface {
	Name() string
	Interval() time.Duration
	Scan(ctx context.Context) ([]Finding, error)
}

// ToAlertEvent converts a Finding to an AlertEvent for the alert engine.
func (f Finding) ToAlertEvent() alert.AlertEvent {
	return alert.AlertEvent{
		Metric:    f.Scanner,
		Severity:  f.Severity,
		Message:   f.Message,
		Timestamp: f.Timestamp,
	}
}
