package security

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jiin/picky/internal/alert"
)

// ServiceScanner monitors that expected services are running by scanning /proc.
type ServiceScanner struct {
	services []string
	procPath string

	mu        sync.Mutex
	running   map[string]bool // tracks which services were seen running
	firstScan bool
}

func NewServiceScanner(services []string, hostProc string) *ServiceScanner {
	if hostProc == "" {
		hostProc = "/proc"
	}
	return &ServiceScanner{
		services: services,
		procPath: hostProc,
		running:  make(map[string]bool),
	}
}

func (s *ServiceScanner) Name() string        { return "service" }
func (s *ServiceScanner) Interval() time.Duration { return 60 * time.Second }

func (s *ServiceScanner) Scan(ctx context.Context) ([]Finding, error) {
	if len(s.services) == 0 {
		return nil, nil
	}

	active := s.findRunningServices()

	s.mu.Lock()
	defer s.mu.Unlock()

	var findings []Finding
	for _, svc := range s.services {
		isRunning := active[svc]
		wasRunning := s.running[svc]

		if !isRunning && wasRunning {
			// Service was running but is now gone.
			findings = append(findings, Finding{
				Scanner:  "service",
				Severity: alert.CRITICAL,
				Message:  fmt.Sprintf("service %q is no longer running", svc),
			})
		} else if !isRunning && !wasRunning {
			// Only alert after the first full scan has completed.
			if s.firstScan {
				findings = append(findings, Finding{
					Scanner:  "service",
					Severity: alert.WARNING,
					Message:  fmt.Sprintf("service %q not found in running processes", svc),
				})
			}
		}
		s.running[svc] = isRunning
	}
	s.firstScan = true

	return findings, nil
}

// findRunningServices scans /proc for processes matching configured service names.
func (s *ServiceScanner) findRunningServices() map[string]bool {
	found := make(map[string]bool)

	entries, err := os.ReadDir(s.procPath)
	if err != nil {
		return found
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		// Only numeric dirs (PIDs).
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}

		comm := readProcComm(filepath.Join(s.procPath, entry.Name(), "comm"))
		if comm == "" {
			continue
		}

		for _, svc := range s.services {
			if matchService(comm, svc) {
				found[svc] = true
			}
		}
	}

	return found
}

// readProcComm reads /proc/[pid]/comm and returns the trimmed process name.
func readProcComm(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// matchService checks if a process comm name matches a service name.
// Handles common patterns: "nginx" matches "nginx", "mariadbd" matches "mariadb".
func matchService(comm, service string) bool {
	comm = strings.ToLower(comm)
	service = strings.ToLower(service)
	// Exact match or prefix match (e.g., "redis-server" starts with "redis").
	return comm == service || strings.HasPrefix(comm, service)
}
