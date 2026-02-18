package scheduler

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

// CronScheduler runs a function at a cron-like schedule.
// Supports simple "M H * * *" format (minute, hour, daily).
type CronScheduler struct {
	hour   int
	minute int
	fn     func(ctx context.Context)
}

// NewCronScheduler parses a cron expression and creates a scheduler.
// Only supports "M H * * *" (daily at H:M).
func NewCronScheduler(cronExpr string, fn func(ctx context.Context)) (*CronScheduler, error) {
	hour, minute, err := parseDailyCron(cronExpr)
	if err != nil {
		return nil, err
	}
	return &CronScheduler{hour: hour, minute: minute, fn: fn}, nil
}

// Run blocks until ctx is cancelled, executing fn at the scheduled time each day.
func (s *CronScheduler) Run(ctx context.Context) {
	log.Info().Int("hour", s.hour).Int("minute", s.minute).Msg("daily scheduler started")

	for {
		next := s.nextRun(time.Now())
		timer := time.NewTimer(time.Until(next))

		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			log.Info().Msg("running scheduled task")
			s.safeRun(ctx)
		}
	}
}

func (s *CronScheduler) safeRun(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Error().Str("panic", fmt.Sprint(r)).Msg("scheduled task panicked")
		}
	}()
	s.fn(ctx)
}

func (s *CronScheduler) nextRun(now time.Time) time.Time {
	next := time.Date(now.Year(), now.Month(), now.Day(), s.hour, s.minute, 0, 0, now.Location())
	if !next.After(now) {
		next = next.Add(24 * time.Hour)
	}
	return next
}

// parseDailyCron parses "M H * * *" format. Returns hour, minute.
func parseDailyCron(expr string) (int, int, error) {
	fields := strings.Fields(expr)
	if len(fields) < 5 {
		return 0, 0, &CronParseError{Expr: expr, Reason: "expected 5 fields"}
	}

	minute, err := strconv.Atoi(fields[0])
	if err != nil || minute < 0 || minute > 59 {
		return 0, 0, &CronParseError{Expr: expr, Reason: "invalid minute"}
	}

	hour, err := strconv.Atoi(fields[1])
	if err != nil || hour < 0 || hour > 23 {
		return 0, 0, &CronParseError{Expr: expr, Reason: "invalid hour"}
	}

	return hour, minute, nil
}

type CronParseError struct {
	Expr   string
	Reason string
}

func (e *CronParseError) Error() string {
	return "invalid cron expression " + strconv.Quote(e.Expr) + ": " + e.Reason
}
