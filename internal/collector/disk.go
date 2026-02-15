package collector

import (
	"context"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
)

type DiskCollector struct {
	path string
}

func NewDiskCollector(path string) *DiskCollector {
	if path == "" {
		path = "/"
	}
	return &DiskCollector{path: path}
}

func (c *DiskCollector) Name() string {
	return "disk"
}

func (c *DiskCollector) Collect(ctx context.Context) ([]Metric, error) {
	now := time.Now()

	usage, err := disk.UsageWithContext(ctx, c.path)
	if err != nil {
		return nil, err
	}

	metrics := []Metric{
		{Name: "disk_usage", Value: usage.UsedPercent, Unit: "%", Timestamp: now},
		{Name: "disk_total", Value: float64(usage.Total) / (1024 * 1024 * 1024), Unit: "GB", Timestamp: now},
		{Name: "disk_used", Value: float64(usage.Used) / (1024 * 1024 * 1024), Unit: "GB", Timestamp: now},
		{Name: "inode_usage", Value: usage.InodesUsedPercent, Unit: "%", Timestamp: now},
	}

	return metrics, nil
}
