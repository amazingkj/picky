package collector

import (
	"context"
	"fmt"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/rs/zerolog/log"
)

type CPUCollector struct {
	initialized bool
}

func NewCPUCollector() *CPUCollector {
	return &CPUCollector{}
}

func (c *CPUCollector) Name() string {
	return "cpu"
}

func (c *CPUCollector) Collect(ctx context.Context) ([]Metric, error) {
	now := time.Now()

	if !c.initialized {
		// First call: do a short blocking read to seed gopsutil's internal state.
		// Subsequent calls use interval=0 (non-blocking delta from previous call).
		cpu.PercentWithContext(ctx, 0, false)
		c.initialized = true
	}

	// interval=0: non-blocking, calculates delta from the previous call's CPU times.
	percentages, err := cpu.PercentWithContext(ctx, 0, false)
	if err != nil {
		return nil, fmt.Errorf("collect cpu percent: %w", err)
	}

	var cpuPercent float64
	if len(percentages) > 0 {
		cpuPercent = percentages[0]
	}

	metrics := []Metric{
		{Name: "cpu_usage", Value: cpuPercent, Unit: "%", Timestamp: now},
	}

	avg, err := load.AvgWithContext(ctx)
	if err != nil {
		log.Debug().Err(err).Msg("failed to read load average")
	} else {
		metrics = append(metrics,
			Metric{Name: "load_1m", Value: avg.Load1, Unit: "", Timestamp: now},
			Metric{Name: "load_5m", Value: avg.Load5, Unit: "", Timestamp: now},
			Metric{Name: "load_15m", Value: avg.Load15, Unit: "", Timestamp: now},
		)
	}

	return metrics, nil
}
