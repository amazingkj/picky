package collector

import (
	"context"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/load"
)

type CPUCollector struct{}

func NewCPUCollector() *CPUCollector {
	return &CPUCollector{}
}

func (c *CPUCollector) Name() string {
	return "cpu"
}

func (c *CPUCollector) Collect(ctx context.Context) ([]Metric, error) {
	now := time.Now()

	percentages, err := cpu.PercentWithContext(ctx, time.Second, false)
	if err != nil {
		return nil, err
	}

	var cpuPercent float64
	if len(percentages) > 0 {
		cpuPercent = percentages[0]
	}

	metrics := []Metric{
		{Name: "cpu_usage", Value: cpuPercent, Unit: "%", Timestamp: now},
	}

	avg, err := load.AvgWithContext(ctx)
	if err == nil {
		metrics = append(metrics,
			Metric{Name: "load_1m", Value: avg.Load1, Unit: "", Timestamp: now},
			Metric{Name: "load_5m", Value: avg.Load5, Unit: "", Timestamp: now},
			Metric{Name: "load_15m", Value: avg.Load15, Unit: "", Timestamp: now},
		)
	}

	return metrics, nil
}
