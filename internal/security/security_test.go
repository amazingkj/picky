package security

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jiin/picky/internal/alert"
)

// --- SSH Scanner ---

func TestSSHScanner_AuthorizedKeysChange(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "testuser")
	sshDir := filepath.Join(home, ".ssh")
	os.MkdirAll(sshDir, 0700)
	os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte("ssh-rsa AAAA testkey"), 0600)

	s := NewSSHScanner(filepath.Join(dir, "auth.log"), []string{"authorized_keys"}, 10, 5*time.Minute)
	s.SetHomeDirs([]string{dir})

	// First scan: baseline, no findings.
	findings, err := s.checkAuthorizedKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings on baseline, got %d", len(findings))
	}

	// Modify file.
	os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte("ssh-rsa BBBB attackerkey"), 0600)

	// Second scan: should detect change.
	findings, err = s.checkAuthorizedKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity != alert.SECURITY {
		t.Errorf("severity = %v, want SECURITY", findings[0].Severity)
	}

	// Third scan with no change: no findings.
	findings, err = s.checkAuthorizedKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings after stabilization, got %d", len(findings))
	}
}

func TestSSHScanner_LoginFailures(t *testing.T) {
	dir := t.TempDir()
	authLog := filepath.Join(dir, "auth.log")

	now := time.Now()
	var lines string
	for i := 0; i < 15; i++ {
		ts := now.Add(-time.Duration(i) * 10 * time.Second)
		lines += fmt.Sprintf("%s sshd[1234]: Failed password for root from 1.2.3.4 port 22\n",
			ts.Format("Jan  2 15:04:05"))
	}
	os.WriteFile(authLog, []byte(lines), 0644)

	s := NewSSHScanner(authLog, nil, 10, 5*time.Minute)

	findings, err := s.checkLoginFailures()
	if err != nil {
		t.Fatal(err)
	}

	if len(findings) == 0 {
		t.Fatal("expected login failure finding")
	}
	if findings[0].Severity != alert.SECURITY {
		t.Errorf("severity = %v, want SECURITY", findings[0].Severity)
	}
}

func TestSSHScanner_LoginFailuresBelowThreshold(t *testing.T) {
	dir := t.TempDir()
	authLog := filepath.Join(dir, "auth.log")

	now := time.Now()
	lines := fmt.Sprintf("%s sshd[1234]: Failed password for root from 1.2.3.4 port 22\n",
		now.Format("Jan  2 15:04:05"))
	os.WriteFile(authLog, []byte(lines), 0644)

	s := NewSSHScanner(authLog, nil, 10, 5*time.Minute)

	findings, err := s.checkLoginFailures()
	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}

func TestSSHScanner_LogOffsetTracking(t *testing.T) {
	dir := t.TempDir()
	authLog := filepath.Join(dir, "auth.log")

	now := time.Now()
	line := fmt.Sprintf("%s sshd[1234]: Failed password for root from 1.2.3.4 port 22\n",
		now.Format("Jan  2 15:04:05"))

	// Write 5 failures.
	os.WriteFile(authLog, []byte(strings.Repeat(line, 5)), 0644)

	s := NewSSHScanner(authLog, nil, 10, 5*time.Minute)

	// First read: 5 failures.
	s.checkLoginFailures()

	// Append 6 more failures (total 11, but only 6 new since offset).
	f, _ := os.OpenFile(authLog, os.O_APPEND|os.O_WRONLY, 0644)
	f.WriteString(strings.Repeat(line, 6))
	f.Close()

	// Second read: should only read the 6 new entries.
	// Total in buffer: 5 + 6 = 11, which exceeds threshold.
	findings, _ := s.checkLoginFailures()
	if len(findings) == 0 {
		t.Fatal("expected finding after accumulated failures")
	}
}

func TestParseAuthLogTimestamp(t *testing.T) {
	ref := time.Date(2026, 2, 15, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		line string
		ok   bool
	}{
		{"Feb 15 10:30:45 server sshd", true},
		{"Feb  5 09:00:01 server sshd", true},
		{"short", false},
	}

	for _, tt := range tests {
		ts := parseAuthLogTimestamp(tt.line, ref)
		if tt.ok && ts.IsZero() {
			t.Errorf("expected valid timestamp for %q", tt.line)
		}
		if !tt.ok && !ts.IsZero() {
			t.Errorf("expected zero timestamp for %q", tt.line)
		}
	}
}

// --- Crontab Scanner ---

func TestCrontabScanner_DetectsChange(t *testing.T) {
	dir := t.TempDir()
	cronFile := filepath.Join(dir, "crontab")
	os.WriteFile(cronFile, []byte("*/5 * * * * /usr/bin/backup"), 0644)

	s := &CrontabScanner{
		cronDirs:  nil,
		cronFiles: []string{cronFile},
		knownHash: make(map[string]string),
	}

	// First scan: baseline.
	findings, err := s.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings on baseline, got %d", len(findings))
	}

	// Modify file.
	os.WriteFile(cronFile, []byte("*/1 * * * * /tmp/miner"), 0644)

	findings, err = s.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity != alert.SECURITY {
		t.Errorf("severity = %v, want SECURITY", findings[0].Severity)
	}
}

func TestCrontabScanner_DetectsDeletion(t *testing.T) {
	dir := t.TempDir()
	cronFile := filepath.Join(dir, "crontab")
	os.WriteFile(cronFile, []byte("# crontab"), 0644)

	s := &CrontabScanner{
		cronDirs:  nil,
		cronFiles: []string{cronFile},
		knownHash: make(map[string]string),
	}

	// Baseline.
	s.Scan(context.Background())

	// Delete file.
	os.Remove(cronFile)

	findings, _ := s.Scan(context.Background())
	if len(findings) != 1 {
		t.Fatalf("expected 1 deletion finding, got %d", len(findings))
	}
}

func TestCrontabScanner_NoChangeNoFinding(t *testing.T) {
	dir := t.TempDir()
	cronFile := filepath.Join(dir, "crontab")
	os.WriteFile(cronFile, []byte("# crontab"), 0644)

	s := &CrontabScanner{
		cronDirs:  nil,
		cronFiles: []string{cronFile},
		knownHash: make(map[string]string),
	}

	s.Scan(context.Background())

	findings, _ := s.Scan(context.Background())
	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}

// --- Filewatch Scanner ---

func TestFilewatchScanner_DetectsExecutable(t *testing.T) {
	dir := t.TempDir()
	execFile := filepath.Join(dir, "suspicious")
	os.WriteFile(execFile, []byte("#!/bin/sh\necho pwned"), 0755)

	// Also write a non-executable file.
	os.WriteFile(filepath.Join(dir, "normal.txt"), []byte("hello"), 0644)

	s := NewFilewatchScanner([]string{dir})

	findings, err := s.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity != alert.SECURITY {
		t.Errorf("severity = %v, want SECURITY", findings[0].Severity)
	}
}

func TestFilewatchScanner_NoRepeatAlert(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "suspicious"), []byte("#!/bin/sh"), 0755)

	s := NewFilewatchScanner([]string{dir})

	// First scan: 1 finding.
	findings, _ := s.Scan(context.Background())
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding on first scan, got %d", len(findings))
	}

	// Second scan: already alerted, 0 findings.
	findings, _ = s.Scan(context.Background())
	if len(findings) != 0 {
		t.Errorf("expected 0 findings on repeat scan, got %d", len(findings))
	}
}

func TestFilewatchScanner_ReAlertsAfterRemovalAndReturn(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "suspicious")
	os.WriteFile(path, []byte("#!/bin/sh"), 0755)

	s := NewFilewatchScanner([]string{dir})

	// First scan: alert.
	s.Scan(context.Background())

	// Remove file.
	os.Remove(path)
	s.Scan(context.Background())

	// Re-create file: should alert again.
	os.WriteFile(path, []byte("#!/bin/sh"), 0755)
	findings, _ := s.Scan(context.Background())
	if len(findings) != 1 {
		t.Errorf("expected 1 finding after re-creation, got %d", len(findings))
	}
}

func TestFilewatchScanner_EmptyDir(t *testing.T) {
	dir := t.TempDir()

	s := NewFilewatchScanner([]string{dir})

	findings, err := s.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}

func TestFilewatchScanner_NonexistentDir(t *testing.T) {
	s := NewFilewatchScanner([]string{"/nonexistent/dir/xyz"})

	findings, err := s.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}

// --- Docker Scanner ---

func TestContainerName(t *testing.T) {
	tests := []struct {
		info containerInfo
		want string
	}{
		{containerInfo{Names: []string{"/myapp"}, ID: "abc123def456"}, "myapp"},
		{containerInfo{Names: []string{"noprefix"}, ID: "abc"}, "noprefix"},
		{containerInfo{Names: nil, ID: "abc123def456789"}, "abc123def456"},
		{containerInfo{Names: nil, ID: "short"}, "short"},
	}

	for _, tt := range tests {
		got := containerName(tt.info)
		if got != tt.want {
			t.Errorf("containerName(%v) = %q, want %q", tt.info, got, tt.want)
		}
	}
}

// --- Finding ---

func TestFinding_ToAlertEvent(t *testing.T) {
	now := time.Now()
	f := Finding{
		Scanner:   "test_scanner",
		Message:   "test message",
		Severity:  alert.SECURITY,
		Timestamp: now,
	}

	event := f.ToAlertEvent()
	if event.Metric != "test_scanner" {
		t.Errorf("metric = %q, want %q", event.Metric, "test_scanner")
	}
	if event.Severity != alert.SECURITY {
		t.Errorf("severity = %v, want SECURITY", event.Severity)
	}
	if event.Message != "test message" {
		t.Errorf("message = %q, want %q", event.Message, "test message")
	}
}

// --- fileHash ---

func TestFileHash(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test")
	os.WriteFile(path, []byte("hello"), 0644)

	h1, err := fileHash(path)
	if err != nil {
		t.Fatal(err)
	}
	if h1 == "" {
		t.Error("expected non-empty hash")
	}

	// Same content = same hash.
	h2, _ := fileHash(path)
	if h1 != h2 {
		t.Error("same content should produce same hash")
	}

	// Different content = different hash.
	os.WriteFile(path, []byte("world"), 0644)
	h3, _ := fileHash(path)
	if h1 == h3 {
		t.Error("different content should produce different hash")
	}
}

func TestFileHash_NotFound(t *testing.T) {
	_, err := fileHash("/nonexistent/file")
	if err == nil {
		t.Error("expected error for missing file")
	}
}
