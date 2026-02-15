package collector

import (
	"context"
	"time"

	"github.com/shirou/gopsutil/v4/mem"
)

type MemoryCollector struct{}

func NewMemoryCollector() *MemoryCollector {
	return &MemoryCollector{}
}

func (c *MemoryCollector) Name() string {
	return "memory"
}

func (c *MemoryCollector) Collect(ctx context.Context) ([]Metric, error) {
	now := time.Now()

	vm, err := mem.VirtualMemoryWithContext(ctx)
	if err != nil {
		return nil, err
	}

	metrics := []Metric{
		{Name: "memory_usage", Value: vm.UsedPercent, Unit: "%", Timestamp: now},
		{Name: "memory_available", Value: float64(vm.Available) / (1024 * 1024 * 1024), Unit: "GB", Timestamp: now},
		{Name: "memory_total", Value: float64(vm.Total) / (1024 * 1024 * 1024), Unit: "GB", Timestamp: now},
	}

	swap, err := mem.SwapMemoryWithContext(ctx)
	if err == nil && swap.Total > 0 {
		metrics = append(metrics,
			Metric{Name: "swap_usage", Value: swap.UsedPercent, Unit: "%", Timestamp: now},
		)
	}

	return metrics, nil
}
