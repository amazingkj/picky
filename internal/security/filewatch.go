package security

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jiin/picky/internal/alert"
)

// FilewatchScanner detects executable files in temporary directories.
type FilewatchScanner struct {
	scanPaths []string

	mu      sync.Mutex
	alerted map[string]bool // tracks files already reported
}

func NewFilewatchScanner(scanPaths []string) *FilewatchScanner {
	return &FilewatchScanner{
		scanPaths: scanPaths,
		alerted:   make(map[string]bool),
	}
}

func (f *FilewatchScanner) Name() string {
	return "filewatch"
}

func (f *FilewatchScanner) Interval() time.Duration {
	return time.Minute
}

func (f *FilewatchScanner) Scan(ctx context.Context) ([]Finding, error) {
	now := time.Now()
	var findings []Finding

	currentFiles := make(map[string]bool)

	for _, dir := range f.scanPaths {
		executables, err := findExecutables(dir)
		if err != nil {
			continue
		}
		for _, path := range executables {
			if ctx.Err() != nil {
				return findings, ctx.Err()
			}
			currentFiles[path] = true

			f.mu.Lock()
			already := f.alerted[path]
			if !already {
				f.alerted[path] = true
			}
			f.mu.Unlock()

			if !already {
				findings = append(findings, Finding{
					Scanner:   "suspicious_executable",
					Message:   fmt.Sprintf("executable file in temp directory: %s", path),
					Severity:  alert.SECURITY,
					Timestamp: now,
				})
			}
		}
	}

	// Clean up alerted entries for files that no longer exist.
	f.mu.Lock()
	for path := range f.alerted {
		if !currentFiles[path] {
			delete(f.alerted, path)
		}
	}
	f.mu.Unlock()

	return findings, nil
}

func findExecutables(dir string) ([]string, error) {
	var results []string

	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // Skip inaccessible entries.
		}
		if d.IsDir() {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return nil
		}

		mode := info.Mode()
		if mode.IsRegular() && mode&0111 != 0 {
			results = append(results, path)
		}

		return nil
	})

	return results, err
}
