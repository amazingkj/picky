package collector

import (
	"context"
	"time"

	"github.com/shirou/gopsutil/v4/sensors"
)

type TempCollector struct{}

func NewTempCollector() *TempCollector {
	return &TempCollector{}
}

func (c *TempCollector) Name() string {
	return "temperature"
}

func (c *TempCollector) Collect(ctx context.Context) ([]Metric, error) {
	now := time.Now()

	temps, err := sensors.TemperaturesWithContext(ctx)
	if err != nil {
		// Temperature sensors may not be available on all systems.
		// Return empty metrics instead of an error.
		return nil, nil
	}

	var maxTemp float64
	for _, t := range temps {
		if t.Temperature > maxTemp {
			maxTemp = t.Temperature
		}
	}

	if maxTemp == 0 {
		return nil, nil
	}

	return []Metric{
		{Name: "cpu_temp", Value: maxTemp, Unit: "°C", Timestamp: now},
	}, nil
}
