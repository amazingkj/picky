package scheduler

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseDailyCron_Valid(t *testing.T) {
	tests := []struct {
		expr         string
		wantHour     int
		wantMinute   int
	}{
		{"0 9 * * *", 9, 0},
		{"30 14 * * *", 14, 30},
		{"0 0 * * *", 0, 0},
		{"59 23 * * *", 23, 59},
	}

	for _, tt := range tests {
		h, m, err := parseDailyCron(tt.expr)
		if err != nil {
			t.Errorf("parseDailyCron(%q) error: %v", tt.expr, err)
			continue
		}
		if h != tt.wantHour || m != tt.wantMinute {
			t.Errorf("parseDailyCron(%q) = (%d, %d), want (%d, %d)", tt.expr, h, m, tt.wantHour, tt.wantMinute)
		}
	}
}

func TestParseDailyCron_Invalid(t *testing.T) {
	tests := []string{
		"",
		"0",
		"0 9",
		"60 9 * * *",
		"-1 9 * * *",
		"0 24 * * *",
		"abc 9 * * *",
		"0 def * * *",
	}

	for _, expr := range tests {
		_, _, err := parseDailyCron(expr)
		if err == nil {
			t.Errorf("parseDailyCron(%q) expected error, got nil", expr)
		}
	}
}

func TestNewCronScheduler(t *testing.T) {
	s, err := NewCronScheduler("0 9 * * *", func(ctx context.Context) {})
	if err != nil {
		t.Fatalf("NewCronScheduler error: %v", err)
	}
	if s.hour != 9 || s.minute != 0 {
		t.Errorf("got hour=%d minute=%d, want hour=9 minute=0", s.hour, s.minute)
	}
}

func TestNewCronScheduler_InvalidExpr(t *testing.T) {
	_, err := NewCronScheduler("invalid", func(ctx context.Context) {})
	if err == nil {
		t.Fatal("expected error for invalid cron expression")
	}
}

func TestCronScheduler_NextRun(t *testing.T) {
	s := &CronScheduler{hour: 9, minute: 0}

	// Before 9:00 → same day.
	now := time.Date(2026, 2, 15, 8, 0, 0, 0, time.UTC)
	next := s.nextRun(now)
	want := time.Date(2026, 2, 15, 9, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Errorf("nextRun(%v) = %v, want %v", now, next, want)
	}

	// After 9:00 → next day.
	now = time.Date(2026, 2, 15, 10, 0, 0, 0, time.UTC)
	next = s.nextRun(now)
	want = time.Date(2026, 2, 16, 9, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Errorf("nextRun(%v) = %v, want %v", now, next, want)
	}

	// Exactly 9:00 → next day.
	now = time.Date(2026, 2, 15, 9, 0, 0, 0, time.UTC)
	next = s.nextRun(now)
	want = time.Date(2026, 2, 16, 9, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Errorf("nextRun(%v) = %v, want %v", now, next, want)
	}
}

func TestCronScheduler_RunCancellation(t *testing.T) {
	var called atomic.Int32
	s, _ := NewCronScheduler("0 9 * * *", func(ctx context.Context) {
		called.Add(1)
	})

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		s.Run(ctx)
		close(done)
	}()

	// Cancel immediately — Run should exit without calling fn.
	cancel()

	select {
	case <-done:
		// ok
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit after context cancellation")
	}

	if called.Load() != 0 {
		t.Error("fn should not have been called after immediate cancellation")
	}
}

func TestCronParseError(t *testing.T) {
	e := &CronParseError{Expr: "bad", Reason: "test reason"}
	msg := e.Error()
	if msg == "" {
		t.Error("error message should not be empty")
	}
}
