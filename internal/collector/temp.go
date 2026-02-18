package collector

import (
	"context"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/sensors"
)

// CPU 패키지 온도 센서 키 (우선순위 순)
var cpuTempSensorKeys = []string{
	"x86_pkg_temp",
	"coretemp_packageid0",
	"coretemp_package_id_0",
}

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

	temp, found := findCPUPackageTemp(temps)
	if !found {
		return nil, nil
	}

	return []Metric{
		{Name: "cpu_temp", Value: temp, Unit: "°C", Timestamp: now},
	}, nil
}

// findCPUPackageTemp searches for the CPU package temperature sensor.
// It matches x86_pkg_temp or coretemp Package id 0 by sensor key.
func findCPUPackageTemp(temps []sensors.TemperatureStat) (float64, bool) {
	for _, key := range cpuTempSensorKeys {
		for _, t := range temps {
			normalized := strings.ReplaceAll(strings.ToLower(t.SensorKey), " ", "_")
			if normalized == key && t.Temperature > 0 {
				return t.Temperature, true
			}
		}
	}
	return 0, false
}
