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

// CrontabScanner detects changes to system and user crontab files.
type CrontabScanner struct {
	cronDirs  []string // e.g. /host/etc/cron.d, /host/var/spool/cron/crontabs
	cronFiles []string // e.g. /host/etc/crontab

	mu        sync.Mutex
	knownHash map[string]string
}

func NewCrontabScanner(watchFiles []string) *CrontabScanner {
	cronDirs := []string{
		"/host/var/spool/cron/crontabs",
		"/host/var/spool/cron",
		"/host/etc/cron.d",
	}

	// Use all provided watchFiles as explicit crontab file paths.
	cronFiles := make([]string, len(watchFiles))
	copy(cronFiles, watchFiles)

	return &CrontabScanner{
		cronDirs:  cronDirs,
		cronFiles: cronFiles,
		knownHash: make(map[string]string),
	}
}

func (c *CrontabScanner) Name() string {
	return "crontab"
}

func (c *CrontabScanner) Interval() time.Duration {
	return time.Minute
}

func (c *CrontabScanner) Scan(ctx context.Context) ([]Finding, error) {
	now := time.Now()
	var findings []Finding

	// Collect all files to check.
	var files []string
	files = append(files, c.cronFiles...)

	for _, dir := range c.cronDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// Track current files to detect deletions.
	currentFiles := make(map[string]bool)

	for _, path := range files {
		hash, err := fileHash(path)
		if err != nil {
			continue // File doesn't exist or is unreadable.
		}
		currentFiles[path] = true

		prev, known := c.knownHash[path]
		if !known {
			c.knownHash[path] = hash
			continue
		}

		if hash != prev {
			c.knownHash[path] = hash
			findings = append(findings, Finding{
				Scanner:   "crontab_change",
				Message:   fmt.Sprintf("crontab modified: %s", path),
				Severity:  alert.SECURITY,
				Timestamp: now,
			})
		}
	}

	// Check for deleted files.
	for path := range c.knownHash {
		if !currentFiles[path] {
			delete(c.knownHash, path)
			findings = append(findings, Finding{
				Scanner:   "crontab_change",
				Message:   fmt.Sprintf("crontab file deleted: %s", path),
				Severity:  alert.SECURITY,
				Timestamp: now,
			})
		}
	}

	return findings, nil
}
