package security

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestServiceScanner_NoServices(t *testing.T) {
	s := NewServiceScanner(nil, "/nonexistent")
	findings, err := s.Scan(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings, got %d", len(findings))
	}
}

func TestServiceScanner_FindsRunning(t *testing.T) {
	// Create fake /proc structure.
	dir := t.TempDir()
	pid1 := filepath.Join(dir, "123")
	os.MkdirAll(pid1, 0o755)
	os.WriteFile(filepath.Join(pid1, "comm"), []byte("nginx\n"), 0o644)

	pid2 := filepath.Join(dir, "456")
	os.MkdirAll(pid2, 0o755)
	os.WriteFile(filepath.Join(pid2, "comm"), []byte("redis-server\n"), 0o644)

	s := NewServiceScanner([]string{"nginx", "redis", "mariadb"}, dir)

	// First scan — initializes state, no alerts for missing services yet.
	findings, err := s.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan 1: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("scan 1: expected 0 findings, got %d", len(findings))
	}

	// Second scan — mariadb was never seen, now we warn.
	findings, err = s.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan 2: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("scan 2: expected 1 finding, got %d", len(findings))
	}
	if findings[0].Scanner != "service" {
		t.Errorf("scanner = %q, want service", findings[0].Scanner)
	}
}

func TestServiceScanner_DetectsDisappearance(t *testing.T) {
	dir := t.TempDir()
	pid1 := filepath.Join(dir, "100")
	os.MkdirAll(pid1, 0o755)
	os.WriteFile(filepath.Join(pid1, "comm"), []byte("nginx\n"), 0o644)

	s := NewServiceScanner([]string{"nginx"}, dir)

	// First scan — nginx is running.
	s.Scan(context.Background())

	// Remove the process.
	os.RemoveAll(pid1)

	// Second scan — nginx disappeared → CRITICAL.
	findings, err := s.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan 2: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity.String() != "CRITICAL" {
		t.Errorf("severity = %s, want CRITICAL", findings[0].Severity)
	}
}

func TestMatchService(t *testing.T) {
	tests := []struct {
		comm, service string
		want          bool
	}{
		{"nginx", "nginx", true},
		{"redis-server", "redis", true},
		{"mariadbd", "mariadb", true},
		{"sshd", "nginx", false},
		{"Nginx", "nginx", true}, // case insensitive
	}
	for _, tt := range tests {
		got := matchService(tt.comm, tt.service)
		if got != tt.want {
			t.Errorf("matchService(%q, %q) = %v, want %v", tt.comm, tt.service, got, tt.want)
		}
	}
}
