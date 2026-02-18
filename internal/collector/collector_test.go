package collector

import (
	"context"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/sensors"
)

func TestCPUCollector(t *testing.T) {
	c := NewCPUCollector()
	if c.Name() != "cpu" {
		t.Errorf("name = %q, want %q", c.Name(), "cpu")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	metrics, err := c.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}

	found := map[string]bool{}
	for _, m := range metrics {
		found[m.Name] = true
		if m.Timestamp.IsZero() {
			t.Errorf("metric %s has zero timestamp", m.Name)
		}
	}

	if !found["cpu_usage"] {
		t.Error("expected cpu_usage metric")
	}
	if !found["load_1m"] {
		t.Error("expected load_1m metric")
	}
}

func TestMemoryCollector(t *testing.T) {
	c := NewMemoryCollector()
	if c.Name() != "memory" {
		t.Errorf("name = %q, want %q", c.Name(), "memory")
	}

	metrics, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	found := map[string]bool{}
	for _, m := range metrics {
		found[m.Name] = true
	}

	if !found["memory_usage"] {
		t.Error("expected memory_usage metric")
	}
	if !found["memory_total"] {
		t.Error("expected memory_total metric")
	}
}

func TestDiskCollector(t *testing.T) {
	c := NewDiskCollector("/")
	if c.Name() != "disk" {
		t.Errorf("name = %q, want %q", c.Name(), "disk")
	}

	metrics, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	found := map[string]bool{}
	for _, m := range metrics {
		found[m.Name] = true
	}

	if !found["disk_usage"] {
		t.Error("expected disk_usage metric")
	}
}

func TestDiskCollector_DefaultPath(t *testing.T) {
	c := NewDiskCollector("")
	if c.path != "/" {
		t.Errorf("default path = %q, want /", c.path)
	}
}

func TestTempCollector(t *testing.T) {
	c := NewTempCollector()
	if c.Name() != "temperature" {
		t.Errorf("name = %q, want %q", c.Name(), "temperature")
	}

	// Temperature may return nil on systems without sensors — that's OK.
	_, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
}

func TestFindCPUPackageTemp(t *testing.T) {
	tests := []struct {
		name      string
		temps     []sensors.TemperatureStat
		wantTemp  float64
		wantFound bool
	}{
		{
			name:      "no sensors",
			temps:     nil,
			wantTemp:  0,
			wantFound: false,
		},
		{
			name: "no matching sensor",
			temps: []sensors.TemperatureStat{
				{SensorKey: "nvme0", Temperature: 45.0},
				{SensorKey: "acpitz", Temperature: 50.0},
			},
			wantTemp:  0,
			wantFound: false,
		},
		{
			name: "x86_pkg_temp match",
			temps: []sensors.TemperatureStat{
				{SensorKey: "nvme0", Temperature: 40.0},
				{SensorKey: "x86_pkg_temp", Temperature: 62.0},
			},
			wantTemp:  62.0,
			wantFound: true,
		},
		{
			name: "coretemp Package id 0 match with spaces",
			temps: []sensors.TemperatureStat{
				{SensorKey: "coretemp Package id 0", Temperature: 55.0},
			},
			wantTemp:  55.0,
			wantFound: true,
		},
		{
			name: "coretemp_packageid0 match",
			temps: []sensors.TemperatureStat{
				{SensorKey: "coretemp_packageid0", Temperature: 58.0},
			},
			wantTemp:  58.0,
			wantFound: true,
		},
		{
			name: "priority: x86_pkg_temp over coretemp",
			temps: []sensors.TemperatureStat{
				{SensorKey: "coretemp_packageid0", Temperature: 50.0},
				{SensorKey: "x86_pkg_temp", Temperature: 65.0},
			},
			wantTemp:  65.0,
			wantFound: true,
		},
		{
			name: "skip zero temperature",
			temps: []sensors.TemperatureStat{
				{SensorKey: "x86_pkg_temp", Temperature: 0},
				{SensorKey: "coretemp_packageid0", Temperature: 55.0},
			},
			wantTemp:  55.0,
			wantFound: true,
		},
		{
			name: "case insensitive match",
			temps: []sensors.TemperatureStat{
				{SensorKey: "X86_Pkg_Temp", Temperature: 70.0},
			},
			wantTemp:  70.0,
			wantFound: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			temp, found := findCPUPackageTemp(tt.temps)
			if found != tt.wantFound {
				t.Errorf("found = %v, want %v", found, tt.wantFound)
			}
			if temp != tt.wantTemp {
				t.Errorf("temp = %v, want %v", temp, tt.wantTemp)
			}
		})
	}
}
