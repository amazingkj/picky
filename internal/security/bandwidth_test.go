package security

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBandwidthScanner_ParsesNetDev(t *testing.T) {
	dir := t.TempDir()
	netDir := filepath.Join(dir, "net")
	os.MkdirAll(netDir, 0o755)

	// Simulated /proc/net/dev content.
	content := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000000    5000    0    0    0     0          0         0  1000000    5000    0    0    0     0       0          0
  eth0: 50000000  100000    0    0    0     0          0         0 30000000   80000    0    0    0     0       0          0
`
	os.WriteFile(filepath.Join(netDir, "dev"), []byte(content), 0o644)

	b := NewBandwidthScanner(dir)

	// First scan — initializes counters, no findings.
	findings, err := b.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan 1: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("scan 1: expected 0 findings, got %d", len(findings))
	}

	// Update counters to simulate traffic (add 1MB rx and 500KB tx in ~1 second).
	content2 := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000000    5000    0    0    0     0          0         0  1000000    5000    0    0    0     0       0          0
  eth0: 51000000  101000    0    0    0     0          0         0 30500000   80500    0    0    0     0       0          0
`
	os.WriteFile(filepath.Join(netDir, "dev"), []byte(content2), 0o644)

	// Advance time slightly to get rate calculation.
	time.Sleep(10 * time.Millisecond)

	// Second scan — normal traffic, no alerts.
	findings, err = b.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan 2: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("scan 2: expected 0 findings for normal traffic, got %d", len(findings))
	}
}

func TestBandwidthScanner_SkipsLoopback(t *testing.T) {
	dir := t.TempDir()
	netDir := filepath.Join(dir, "net")
	os.MkdirAll(netDir, 0o755)

	content := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 999999999999    5000    0    0    0     0          0         0  999999999999    5000    0    0    0     0       0          0
`
	os.WriteFile(filepath.Join(netDir, "dev"), []byte(content), 0o644)

	b := NewBandwidthScanner(dir)
	stats, err := b.readNetDev()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := stats["lo"]; ok {
		t.Error("loopback should be skipped")
	}
}
