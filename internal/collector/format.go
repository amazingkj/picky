package collector

import "fmt"

// MetricOrder defines the display order for metrics on dashboard and reports.
var MetricOrder = []string{
	"cpu_usage", "memory_usage", "disk_usage", "swap_usage",
	"cpu_temp", "load_1m", "inode_usage",
}

// MetricDisplayName returns a human-friendly label for a metric name.
func MetricDisplayName(name string) string {
	names := map[string]string{
		"cpu_usage":    "CPU",
		"memory_usage": "Memory",
		"disk_usage":   "Disk",
		"swap_usage":   "Swap",
		"cpu_temp":     "Temperature",
		"load_1m":      "Load (1m)",
		"inode_usage":  "Inode",
	}
	if n, ok := names[name]; ok {
		return n
	}
	return name
}

// FormatMetricValue formats a metric value for display.
func FormatMetricValue(m Metric) string {
	switch m.Unit {
	case "%", "°C":
		return fmt.Sprintf("%.1f", m.Value)
	case "GB":
		return fmt.Sprintf("%.2f GB", m.Value)
	default:
		return fmt.Sprintf("%.2f", m.Value)
	}
}
