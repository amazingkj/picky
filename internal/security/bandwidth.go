package security

import (
	"bufio"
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

// BandwidthScanner monitors network bandwidth by reading /proc/net/dev.
// Alerts when sustained throughput exceeds the threshold (possible data exfil or DDoS).
type BandwidthScanner struct {
	procPath string

	mu        sync.Mutex
	prevStats map[string]bwStats
	prevTime  time.Time
}

type bwStats struct {
	rxBytes uint64
	txBytes uint64
}

func NewBandwidthScanner(hostProc string) *BandwidthScanner {
	if hostProc == "" {
		hostProc = "/proc"
	}
	return &BandwidthScanner{
		procPath:  hostProc,
		prevStats: make(map[string]bwStats),
	}
}

func (b *BandwidthScanner) Name() string            { return "bandwidth" }
func (b *BandwidthScanner) Interval() time.Duration { return 30 * time.Second }

func (b *BandwidthScanner) Scan(ctx context.Context) ([]Finding, error) {
	stats, err := b.readNetDev()
	if err != nil {
		return nil, err
	}

	now := time.Now()

	b.mu.Lock()
	defer b.mu.Unlock()

	var findings []Finding

	if !b.prevTime.IsZero() {
		elapsed := now.Sub(b.prevTime).Seconds()
		if elapsed > 0 {
			for iface, curr := range stats {
				prev, ok := b.prevStats[iface]
				if !ok {
					continue
				}

				rxRate := float64(curr.rxBytes-prev.rxBytes) / elapsed
				txRate := float64(curr.txBytes-prev.txBytes) / elapsed

				// Alert on very high bandwidth: >100 MB/s sustained.
				const threshold = 100 * 1024 * 1024 // 100 MB/s
				if rxRate > threshold {
					findings = append(findings, Finding{
						Scanner:   "bandwidth",
						Severity:  alert.WARNING,
						Message:   fmt.Sprintf("high inbound traffic on %s: %.1f MB/s", iface, rxRate/(1024*1024)),
						Timestamp: now,
					})
				}
				if txRate > threshold {
					findings = append(findings, Finding{
						Scanner:   "bandwidth",
						Severity:  alert.WARNING,
						Message:   fmt.Sprintf("high outbound traffic on %s: %.1f MB/s", iface, txRate/(1024*1024)),
						Timestamp: now,
					})
				}
			}
		}
	}

	b.prevStats = stats
	b.prevTime = now

	return findings, nil
}

// readNetDev parses /proc/net/dev and returns per-interface byte counters.
func (b *BandwidthScanner) readNetDev() (map[string]bwStats, error) {
	path := filepath.Join(b.procPath, "net", "dev")
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	result := make(map[string]bwStats)
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		if lineNum <= 2 {
			continue // skip header lines
		}

		line := scanner.Text()
		colonIdx := strings.IndexByte(line, ':')
		if colonIdx == -1 {
			continue
		}

		iface := strings.TrimSpace(line[:colonIdx])
		if iface == "lo" {
			continue // skip loopback
		}

		fields := strings.Fields(line[colonIdx+1:])
		if len(fields) < 9 {
			continue
		}

		rxBytes, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		txBytes, err := strconv.ParseUint(fields[8], 10, 64)
		if err != nil {
			continue
		}

		result[iface] = bwStats{rxBytes: rxBytes, txBytes: txBytes}
	}

	return result, scanner.Err()
}

// GetRates returns current bandwidth rates for all interfaces in bytes/sec.
// Returns map[interface] -> [rxRate, txRate].
func (b *BandwidthScanner) GetRates() map[string][2]float64 {
	stats, err := b.readNetDev()
	if err != nil {
		return nil
	}

	now := time.Now()

	b.mu.Lock()
	defer b.mu.Unlock()

	rates := make(map[string][2]float64)
	if !b.prevTime.IsZero() {
		elapsed := now.Sub(b.prevTime).Seconds()
		if elapsed > 0 {
			for iface, curr := range stats {
				prev, ok := b.prevStats[iface]
				if !ok {
					continue
				}
				rxRate := float64(curr.rxBytes-prev.rxBytes) / elapsed
				txRate := float64(curr.txBytes-prev.txBytes) / elapsed
				rates[iface] = [2]float64{rxRate, txRate}
			}
		}
	}

	return rates
}
