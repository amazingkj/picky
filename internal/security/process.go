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

	"github.com/rs/zerolog/log"

	"github.com/jiin/picky/internal/alert"
)

// ProcessScanner detects hidden processes by comparing /proc PIDs with ps output.
// Rootkits like libprocesshider.so hide processes from ps but not from /proc.
//
// In Docker: reads /host/proc for kernel-level PID listing and uses nsenter to
// run ps in the host's PID namespace (where LD_PRELOAD rootkits may hide processes).
type ProcessScanner struct {
	procPath    string // e.g. /host/proc or /proc
	useNsenter bool   // true when running inside a container with host /proc mounted
}

func NewProcessScanner(procPath string) *ProcessScanner {
	if procPath == "" {
		procPath = "/proc"
	}
	// Detect Docker: if procPath differs from /proc, we're likely in a container.
	useNsenter := procPath != "/proc"
	return &ProcessScanner{procPath: procPath, useNsenter: useNsenter}
}

func (p *ProcessScanner) Name() string {
	return "process"
}

func (p *ProcessScanner) Interval() time.Duration {
	return 60 * time.Second
}

func (p *ProcessScanner) Scan(ctx context.Context) ([]Finding, error) {
	// Guard the entire scan with a 10s timeout to prevent blocking.
	scanCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	now := time.Now()
	var findings []Finding

	procPIDs, err := p.getProcPIDs()
	if err != nil {
		return nil, fmt.Errorf("read proc pids: %w", err)
	}

	psPIDs, err := p.getPsPIDs(scanCtx)
	if err != nil {
		log.Warn().Err(err).Bool("nsenter", p.useNsenter).
			Msg("process: failed to get ps PIDs, skipping hidden process check")
		return nil, nil
	}

	// Find PIDs visible in /proc but not in ps output (hidden from userspace).
	psSet := make(map[int]bool, len(psPIDs))
	for _, pid := range psPIDs {
		psSet[pid] = true
	}

	for _, pid := range procPIDs {
		if scanCtx.Err() != nil {
			break
		}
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

// getPsPIDs returns PIDs from ps output. In Docker mode, uses nsenter to run
// ps in the host's PID+mount namespace so that LD_PRELOAD rootkits can take effect.
func (p *ProcessScanner) getPsPIDs(ctx context.Context) ([]int, error) {
	var cmd *exec.Cmd
	if p.useNsenter {
		cmd = exec.CommandContext(ctx, "nsenter", "-t", "1", "-p", "-m", "--",
			"ps", "-eo", "pid", "--no-headers")
	} else {
		cmd = exec.CommandContext(ctx, "ps", "-eo", "pid", "--no-headers")
	}

	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	return parsePsPIDs(out), nil
}

func parsePsPIDs(data []byte) []int {
	var pids []int
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		pid, err := strconv.Atoi(line)
		if err != nil {
			continue
		}
		pids = append(pids, pid)
	}
	return pids
}

func (p *ProcessScanner) readCmdline(pid int) string {
	path := filepath.Join(p.procPath, strconv.Itoa(pid), "cmdline")
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	// cmdline uses null bytes as separators.
	return strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
}
