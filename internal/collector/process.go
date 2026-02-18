package collector

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"
)

// TopProcess holds info about a high-CPU process.
type TopProcess struct {
	PID  int32
	Name string
	CPU  float64
	Mem  float32
}

// GetTopProcesses returns the top N processes sorted by CPU usage.
func GetTopProcesses(ctx context.Context, n int) []TopProcess {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil
	}

	var infos []TopProcess
	for _, p := range procs {
		cpu, err := p.CPUPercentWithContext(ctx)
		if err != nil {
			continue
		}
		mem, _ := p.MemoryPercentWithContext(ctx)
		name, _ := p.NameWithContext(ctx)
		infos = append(infos, TopProcess{PID: p.Pid, Name: name, CPU: cpu, Mem: mem})
	}

	sort.Slice(infos, func(i, j int) bool {
		return infos[i].CPU > infos[j].CPU
	})

	if len(infos) > n {
		infos = infos[:n]
	}
	return infos
}

// FormatTopProcesses returns a short summary string like "[nginx(45.2%), node(12.1%)]".
func FormatTopProcesses(procs []TopProcess) string {
	if len(procs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(procs))
	for _, p := range procs {
		if p.CPU == 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s(%.1f%%)", p.Name, p.CPU))
	}
	if len(parts) == 0 {
		return ""
	}
	return "[" + strings.Join(parts, ", ") + "]"
}
