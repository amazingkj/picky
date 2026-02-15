package security

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/jiin/picky/internal/alert"
)

// SSHScanner monitors authorized_keys integrity and SSH login failures.
type SSHScanner struct {
	authLogPath    string
	homeDirs       []string // e.g. ["/host/home", "/host/root"]
	watchUserFiles []string
	failThreshold  int
	failWindow     time.Duration

	mu        sync.Mutex
	knownHash map[string]string // file path -> SHA256 hex

	logMu      sync.Mutex
	lastOffset int64 // track auth.log read position
	failBuffer []time.Time
}

func NewSSHScanner(authLogPath string, watchUserFiles []string, failThreshold int, failWindow time.Duration) *SSHScanner {
	return &SSHScanner{
		authLogPath:    authLogPath,
		homeDirs:       []string{"/host/home", "/host/root"},
		watchUserFiles: watchUserFiles,
		failThreshold:  failThreshold,
		failWindow:     failWindow,
		knownHash:      make(map[string]string),
	}
}

// SetHomeDirs overrides the default home directories (for testing).
func (s *SSHScanner) SetHomeDirs(dirs []string) {
	s.homeDirs = dirs
}

func (s *SSHScanner) Name() string {
	return "ssh"
}

func (s *SSHScanner) Interval() time.Duration {
	return time.Minute
}

func (s *SSHScanner) Scan(ctx context.Context) ([]Finding, error) {
	var findings []Finding

	keyFindings, err := s.checkAuthorizedKeys()
	if err != nil {
		log.Debug().Err(err).Msg("ssh: authorized_keys check failed")
	} else {
		findings = append(findings, keyFindings...)
	}

	failFindings, err := s.checkLoginFailures()
	if err != nil {
		log.Debug().Err(err).Msg("ssh: login failure check failed")
	} else {
		findings = append(findings, failFindings...)
	}

	return findings, nil
}

func (s *SSHScanner) checkAuthorizedKeys() ([]Finding, error) {
	var findings []Finding
	now := time.Now()

	var homes []string
	for _, dir := range s.homeDirs {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		// Always include the directory itself (handles e.g. /host/root).
		homes = append(homes, dir)
		// Also include child directories (handles e.g. /host/home/user1, /host/home/user2).
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				homes = append(homes, filepath.Join(dir, e.Name()))
			}
		}
	}

	for _, home := range homes {
		for _, filename := range s.watchUserFiles {
			path := filepath.Join(home, ".ssh", filename)
			if filename != "authorized_keys" {
				path = filepath.Join(home, filename)
			}

			hash, err := fileHash(path)
			if err != nil {
				continue
			}

			s.mu.Lock()
			prev, known := s.knownHash[path]
			if !known {
				s.knownHash[path] = hash
				s.mu.Unlock()
				continue
			}

			if hash != prev {
				s.knownHash[path] = hash
				s.mu.Unlock()
				findings = append(findings, Finding{
					Scanner:   "ssh_key_tamper",
					Message:   fmt.Sprintf("file modified: %s (hash changed)", path),
					Severity:  alert.SECURITY,
					Timestamp: now,
				})
				continue
			}
			s.mu.Unlock()
		}
	}

	return findings, nil
}

func (s *SSHScanner) checkLoginFailures() ([]Finding, error) {
	now := time.Now()

	newFailures, err := s.readNewLogEntries(now)
	if err != nil {
		return nil, err
	}

	s.logMu.Lock()
	s.failBuffer = append(s.failBuffer, newFailures...)
	// Prune entries outside the window.
	cutoff := now.Add(-s.failWindow)
	pruned := s.failBuffer[:0]
	for _, ts := range s.failBuffer {
		if ts.After(cutoff) {
			pruned = append(pruned, ts)
		}
	}
	s.failBuffer = pruned
	count := len(s.failBuffer)
	s.logMu.Unlock()

	if count >= s.failThreshold {
		return []Finding{{
			Scanner:   "ssh_login_failure",
			Message:   fmt.Sprintf("SSH login failures: %d in last %s (threshold: %d)", count, s.failWindow, s.failThreshold),
			Severity:  alert.SECURITY,
			Timestamp: now,
		}}, nil
	}

	return nil, nil
}

// readNewLogEntries reads auth.log from the last offset and returns timestamps of failed login entries.
func (s *SSHScanner) readNewLogEntries(ref time.Time) ([]time.Time, error) {
	f, err := os.Open(s.authLogPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}

	s.logMu.Lock()
	// Check for log rotation (file shrunk).
	if info.Size() < s.lastOffset {
		s.lastOffset = 0
	}
	offset := s.lastOffset
	s.logMu.Unlock()

	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}

	var timestamps []time.Time
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.Contains(line, "Failed password") && !strings.Contains(line, "authentication failure") {
			continue
		}
		ts := parseAuthLogTimestamp(line, ref)
		if !ts.IsZero() {
			timestamps = append(timestamps, ts)
		}
	}

	newOffset, _ := f.Seek(0, io.SeekCurrent)
	s.logMu.Lock()
	s.lastOffset = newOffset
	s.logMu.Unlock()

	return timestamps, nil
}

// parseAuthLogTimestamp parses syslog timestamps like "Feb 15 10:30:45" or "Feb  5 09:00:01".
// Uses the reference time's year since syslog doesn't include year.
func parseAuthLogTimestamp(line string, ref time.Time) time.Time {
	// Syslog timestamp is the first 3 space-separated fields: "Mon", "DD", "HH:MM:SS".
	fields := strings.SplitN(line, " ", 5)
	// Filter out empty strings from double spaces (e.g. "Feb  5").
	var parts []string
	for _, f := range fields {
		if f != "" {
			parts = append(parts, f)
		}
	}
	if len(parts) < 3 {
		return time.Time{}
	}

	tsStr := parts[0] + " " + parts[1] + " " + parts[2]
	ts, err := time.Parse("Jan 2 15:04:05", tsStr)
	if err != nil {
		return time.Time{}
	}
	return ts.AddDate(ref.Year(), 0, 0)
}

func fileHash(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h), nil
}
