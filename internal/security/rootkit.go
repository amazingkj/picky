package security

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jiin/picky/internal/alert"
)

// Known suspicious kernel module names commonly used by rootkits.
var suspiciousModules = map[string]bool{
	"diamorphine":      true,
	"reptile":          true,
	"suterusu":         true,
	"adore-ng":         true,
	"knark":            true,
	"rkkit":            true,
	"processhider":     true,
	"libprocesshider":  true,
	"hideproc":         true,
}

// RootkitScanner monitors /etc/ld.so.preload for LD_PRELOAD rootkits
// and /proc/modules for suspicious kernel modules.
type RootkitScanner struct {
	preloadPath string // e.g. /host/etc/ld.so.preload
	modulesPath string // e.g. /host/proc/modules
	ldConfigDir string // e.g. /host/etc/ld.so.conf.d

	mu      sync.Mutex
	alerted map[string]bool
	knownPreload map[string]fileState
}

func NewRootkitScanner(hostEtc, procPath string) *RootkitScanner {
	if hostEtc == "" {
		hostEtc = "/host/etc"
	}
	if procPath == "" {
		procPath = "/host/proc"
	}
	return &RootkitScanner{
		preloadPath:  filepath.Join(hostEtc, "ld.so.preload"),
		modulesPath:  filepath.Join(procPath, "modules"),
		ldConfigDir:  filepath.Join(hostEtc, "ld.so.conf.d"),
		alerted:      make(map[string]bool),
		knownPreload: make(map[string]fileState),
	}
}

func (r *RootkitScanner) Name() string {
	return "rootkit"
}

func (r *RootkitScanner) Interval() time.Duration {
	return time.Minute
}

func (r *RootkitScanner) Scan(ctx context.Context) ([]Finding, error) {
	now := time.Now()
	var findings []Finding

	// Check 1: /etc/ld.so.preload existence and changes.
	f1 := r.checkLDPreload(now)
	findings = append(findings, f1...)

	// Check 2: Suspicious kernel modules in /proc/modules.
	f2 := r.checkKernelModules(now)
	findings = append(findings, f2...)

	return findings, nil
}

func (r *RootkitScanner) checkLDPreload(now time.Time) []Finding {
	var findings []Finding

	r.mu.Lock()
	known, exists := r.knownPreload[r.preloadPath]
	r.mu.Unlock()

	var knownPtr *fileState
	if exists {
		knownPtr = &known
	}

	newState, changed, err := checkFileChanged(r.preloadPath, knownPtr)
	if err != nil {
		// File doesn't exist — that's normal. If it previously existed, alert.
		if exists {
			r.mu.Lock()
			delete(r.knownPreload, r.preloadPath)
			r.mu.Unlock()
		}
		return nil
	}

	r.mu.Lock()
	r.knownPreload[r.preloadPath] = newState
	r.mu.Unlock()

	// First time seeing the file, or content changed — check entries.
	if !exists || changed {
		entries := r.readPreloadEntries()
		if len(entries) > 0 {
			findings = append(findings, Finding{
				Scanner:   "ld_preload_rootkit",
				Message:   fmt.Sprintf("ld.so.preload contains entries (possible rootkit): %s", strings.Join(entries, ", ")),
				Severity:  alert.SECURITY,
				Timestamp: now,
			})
		}
	}

	return findings
}

func (r *RootkitScanner) readPreloadEntries() []string {
	f, err := os.Open(r.preloadPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var entries []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		entries = append(entries, line)
	}
	return entries
}

func (r *RootkitScanner) checkKernelModules(now time.Time) []Finding {
	f, err := os.Open(r.modulesPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var findings []Finding
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		modName := strings.ToLower(fields[0])

		if !suspiciousModules[modName] {
			continue
		}

		key := "module:" + modName
		r.mu.Lock()
		already := r.alerted[key]
		if !already {
			r.alerted[key] = true
		}
		r.mu.Unlock()

		if !already {
			findings = append(findings, Finding{
				Scanner:   "suspicious_kernel_module",
				Message:   fmt.Sprintf("suspicious kernel module loaded: %s", fields[0]),
				Severity:  alert.SECURITY,
				Timestamp: now,
			})
		}
	}

	return findings
}
