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

	s := NewSSHScanner(filepath.Join(dir, "auth.log"), []string{"authorized_keys"}, nil, 10, 5*time.Minute)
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

func TestSSHScanner_SystemFileChange(t *testing.T) {
	dir := t.TempDir()
	passwdFile := filepath.Join(dir, "passwd")
	os.WriteFile(passwdFile, []byte("root:x:0:0:root:/root:/bin/bash"), 0644)

	s := NewSSHScanner(filepath.Join(dir, "auth.log"), nil, []string{passwdFile}, 10, 5*time.Minute)

	// First scan: baseline.
	findings := s.checkSystemFiles()
	if len(findings) != 0 {
		t.Errorf("expected 0 findings on baseline, got %d", len(findings))
	}

	// Modify file.
	os.WriteFile(passwdFile, []byte("root:x:0:0:root:/root:/bin/bash\nevil:x:0:0::/tmp:/bin/sh"), 0644)

	// Second scan: should detect change.
	findings = s.checkSystemFiles()
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Scanner != "system_file_tamper" {
		t.Errorf("scanner = %q, want system_file_tamper", findings[0].Scanner)
	}
	if findings[0].Severity != alert.SECURITY {
		t.Errorf("severity = %v, want SECURITY", findings[0].Severity)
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

	s := NewSSHScanner(authLog, nil, nil, 10, 5*time.Minute)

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

	s := NewSSHScanner(authLog, nil, nil, 10, 5*time.Minute)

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

	s := NewSSHScanner(authLog, nil, nil, 10, 5*time.Minute)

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
	loc := time.FixedZone("KST", 9*60*60)
	ref := time.Date(2026, 2, 15, 12, 0, 0, 0, loc)

	tests := []struct {
		name     string
		line     string
		wantZero bool
		wantYear int
		wantMon  time.Month
		wantDay  int
		wantHour int
	}{
		{
			name:     "normal timestamp",
			line:     "Feb 15 10:30:45 server sshd",
			wantYear: 2026, wantMon: time.February, wantDay: 15, wantHour: 10,
		},
		{
			name:     "single digit day with double space",
			line:     "Feb  5 09:00:01 server sshd",
			wantYear: 2026, wantMon: time.February, wantDay: 5, wantHour: 9,
		},
		{
			name:     "short line",
			line:     "short",
			wantZero: true,
		},
		{
			name:     "empty line",
			line:     "",
			wantZero: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := parseAuthLogTimestamp(tt.line, ref)
			if tt.wantZero {
				if !ts.IsZero() {
					t.Errorf("expected zero timestamp for %q, got %v", tt.line, ts)
				}
				return
			}
			if ts.IsZero() {
				t.Fatalf("expected valid timestamp for %q", tt.line)
			}
			if ts.Year() != tt.wantYear {
				t.Errorf("year = %d, want %d", ts.Year(), tt.wantYear)
			}
			if ts.Month() != tt.wantMon {
				t.Errorf("month = %v, want %v", ts.Month(), tt.wantMon)
			}
			if ts.Day() != tt.wantDay {
				t.Errorf("day = %d, want %d", ts.Day(), tt.wantDay)
			}
			if ts.Hour() != tt.wantHour {
				t.Errorf("hour = %d, want %d", ts.Hour(), tt.wantHour)
			}
			if ts.Location() != loc {
				t.Errorf("location = %v, want %v", ts.Location(), loc)
			}
		})
	}
}

func TestParseAuthLogTimestamp_YearWrap(t *testing.T) {
	loc := time.FixedZone("KST", 9*60*60)
	// Reference time is Jan 1, but log entry says Dec 31 → should be previous year.
	ref := time.Date(2026, 1, 1, 0, 30, 0, 0, loc)

	ts := parseAuthLogTimestamp("Dec 31 23:59:59 server sshd", ref)
	if ts.IsZero() {
		t.Fatal("expected valid timestamp")
	}
	if ts.Year() != 2025 {
		t.Errorf("year = %d, want 2025 (year-wrap)", ts.Year())
	}
	if ts.Month() != time.December || ts.Day() != 31 {
		t.Errorf("date = %v, want Dec 31", ts)
	}
}

func TestParseAuthLogTimestamp_SameYear(t *testing.T) {
	loc := time.FixedZone("KST", 9*60*60)
	// Reference time is March, log entry says Feb → same year (no wrap).
	ref := time.Date(2026, 3, 15, 12, 0, 0, 0, loc)

	ts := parseAuthLogTimestamp("Feb 28 10:00:00 server sshd", ref)
	if ts.IsZero() {
		t.Fatal("expected valid timestamp")
	}
	if ts.Year() != 2026 {
		t.Errorf("year = %d, want 2026", ts.Year())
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
		knownFiles: make(map[string]fileState),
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
		knownFiles: make(map[string]fileState),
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
		knownFiles: make(map[string]fileState),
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

// --- Process Scanner ---

func TestNewProcessScanner_DefaultProc(t *testing.T) {
	p := NewProcessScanner("")
	if p.procPath != "/proc" {
		t.Errorf("procPath = %q, want /proc", p.procPath)
	}
	if p.useNsenter {
		t.Error("useNsenter should be false for /proc")
	}
}

func TestNewProcessScanner_HostProc(t *testing.T) {
	p := NewProcessScanner("/host/proc")
	if p.procPath != "/host/proc" {
		t.Errorf("procPath = %q, want /host/proc", p.procPath)
	}
	if !p.useNsenter {
		t.Error("useNsenter should be true for /host/proc")
	}
}

func TestParsePsPIDs(t *testing.T) {
	input := []byte("  1\n  42\n 123\n  abc\n 999\n")
	pids := parsePsPIDs(input)

	want := []int{1, 42, 123, 999}
	if len(pids) != len(want) {
		t.Fatalf("got %d pids, want %d", len(pids), len(want))
	}
	for i, pid := range pids {
		if pid != want[i] {
			t.Errorf("pid[%d] = %d, want %d", i, pid, want[i])
		}
	}
}

func TestParsePsPIDs_Empty(t *testing.T) {
	pids := parsePsPIDs([]byte(""))
	if len(pids) != 0 {
		t.Errorf("expected 0 pids, got %d", len(pids))
	}
}

func TestProcessScanner_GetProcPIDs(t *testing.T) {
	dir := t.TempDir()
	// Create fake /proc-like directories.
	os.Mkdir(filepath.Join(dir, "1"), 0755)
	os.Mkdir(filepath.Join(dir, "42"), 0755)
	os.Mkdir(filepath.Join(dir, "self"), 0755) // non-numeric, should be skipped
	os.WriteFile(filepath.Join(dir, "stat"), []byte("info"), 0644) // file, not dir

	p := &ProcessScanner{procPath: dir}
	pids, err := p.getProcPIDs()
	if err != nil {
		t.Fatal(err)
	}

	pidSet := make(map[int]bool)
	for _, pid := range pids {
		pidSet[pid] = true
	}

	if !pidSet[1] || !pidSet[42] {
		t.Errorf("expected PIDs 1 and 42, got %v", pids)
	}
	if len(pids) != 2 {
		t.Errorf("expected 2 PIDs, got %d", len(pids))
	}
}

func TestProcessScanner_ReadCmdline(t *testing.T) {
	dir := t.TempDir()
	pidDir := filepath.Join(dir, "123")
	os.Mkdir(pidDir, 0755)
	// cmdline uses null bytes as separators.
	os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("/usr/bin/miner\x00--cpu\x00--threads=4"), 0644)

	p := &ProcessScanner{procPath: dir}
	cmd := p.readCmdline(123)
	if cmd != "/usr/bin/miner --cpu --threads=4" {
		t.Errorf("cmdline = %q, want %q", cmd, "/usr/bin/miner --cpu --threads=4")
	}
}

func TestProcessScanner_ReadCmdline_Empty(t *testing.T) {
	dir := t.TempDir()
	pidDir := filepath.Join(dir, "1")
	os.Mkdir(pidDir, 0755)
	os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte(""), 0644)

	p := &ProcessScanner{procPath: dir}
	cmd := p.readCmdline(1)
	if cmd != "" {
		t.Errorf("expected empty cmdline for kernel thread, got %q", cmd)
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

// --- checkFileChanged ---

func TestCheckFileChanged_FirstTime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test")
	os.WriteFile(path, []byte("hello"), 0644)

	state, changed, err := checkFileChanged(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Error("first check should not report changed")
	}
	if state.hash == "" {
		t.Error("expected non-empty hash")
	}
	if state.mtime.IsZero() {
		t.Error("expected non-zero mtime")
	}
}

func TestCheckFileChanged_NoChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test")
	os.WriteFile(path, []byte("hello"), 0644)

	state, _, _ := checkFileChanged(path, nil)

	// Second check with same state — mtime fast-path should skip hash.
	state2, changed, err := checkFileChanged(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Error("unchanged file should not report changed")
	}
	if state2.hash != state.hash {
		t.Error("hash should be identical")
	}
}

func TestCheckFileChanged_ContentChanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test")
	os.WriteFile(path, []byte("hello"), 0644)

	state, _, _ := checkFileChanged(path, nil)

	// Modify content — ensure mtime updates.
	time.Sleep(10 * time.Millisecond)
	os.WriteFile(path, []byte("world"), 0644)

	_, changed, err := checkFileChanged(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Error("modified file should report changed")
	}
}

func TestCheckFileChanged_MtimeChangedContentSame(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test")
	os.WriteFile(path, []byte("hello"), 0644)

	state, _, _ := checkFileChanged(path, nil)

	// Touch file (same content, new mtime).
	time.Sleep(10 * time.Millisecond)
	os.WriteFile(path, []byte("hello"), 0644)

	_, changed, err := checkFileChanged(path, &state)
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Error("same content with different mtime should not report changed")
	}
}
