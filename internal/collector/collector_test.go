package collector

import (
	"context"
	"testing"
	"time"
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
