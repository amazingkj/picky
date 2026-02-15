package security

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jiin/picky/internal/alert"
)

// ProcessScanner detects hidden processes by comparing /proc PIDs with ps output.
// Rootkits like libprocesshider.so hide processes from ps but not from /proc.
type ProcessScanner struct {
	procPath string // e.g. /host/proc or /proc
}

func NewProcessScanner(procPath string) *ProcessScanner {
	if procPath == "" {
		procPath = "/proc"
	}
	return &ProcessScanner{procPath: procPath}
}

func (p *ProcessScanner) Name() string {
	return "process"
}

func (p *ProcessScanner) Interval() time.Duration {
	return 30 * time.Second
}

func (p *ProcessScanner) Scan(ctx context.Context) ([]Finding, error) {
	now := time.Now()
	var findings []Finding

	procPIDs, err := p.getProcPIDs()
	if err != nil {
		return nil, fmt.Errorf("read proc pids: %w", err)
	}

	psPIDs, err := getPsPIDs(ctx)
	if err != nil {
		return nil, fmt.Errorf("get ps pids: %w", err)
	}

	// Find PIDs visible in /proc but not in ps output (hidden from userspace).
	psSet := make(map[int]bool, len(psPIDs))
	for _, pid := range psPIDs {
		psSet[pid] = true
	}

	for _, pid := range procPIDs {
		if psSet[pid] {
			continue
		}
		// Skip kernel threads (no cmdline).
		cmdline := p.readCmdline(pid)
		if cmdline == "" {
			continue
		}

		findings = append(findings, Finding{
			Scanner:   "hidden_process",
			Message:   fmt.Sprintf("hidden process detected: PID %d, cmd: %s", pid, cmdline),
			Severity:  alert.SECURITY,
			Timestamp: now,
		})
	}

	return findings, nil
}

func (p *ProcessScanner) getProcPIDs() ([]int, error) {
	entries, err := os.ReadDir(p.procPath)
	if err != nil {
		return nil, err
	}

	var pids []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		pids = append(pids, pid)
	}
	return pids, nil
}

func getPsPIDs(ctx context.Context) ([]int, error) {
	cmd := exec.CommandContext(ctx, "ps", "-eo", "pid", "--no-headers")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	var pids []int
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		pid, err := strconv.Atoi(line)
		if err != nil {
			continue
		}
		pids = append(pids, pid)
	}
	return pids, nil
}

func (p *ProcessScanner) readCmdline(pid int) string {
	path := filepath.Join(p.procPath, strconv.Itoa(pid), "cmdline")
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	// cmdline uses null bytes as separators.
	return strings.ReplaceAll(string(data), "\x00", " ")
}
