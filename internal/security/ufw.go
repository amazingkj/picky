package security

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/jiin/picky/internal/alert"
)

// UFWScanner monitors kernel log for UFW BLOCK entries and alerts on high block rates.
type UFWScanner struct {
	kernLogPath string
	threshold   int           // alert when blocks exceed this count
	window      time.Duration // within this time window

	mu         sync.Mutex
	lastOffset int64
	blockTimes []time.Time
}

func NewUFWScanner(kernLogPath string, threshold int, window time.Duration) *UFWScanner {
	if kernLogPath == "" {
		kernLogPath = "/host/var/log/kern.log"
	}
	if threshold == 0 {
		threshold = 100
	}
	if window == 0 {
		window = 5 * time.Minute
	}
	return &UFWScanner{
		kernLogPath: kernLogPath,
		threshold:   threshold,
		window:      window,
	}
}

func (u *UFWScanner) Name() string {
	return "ufw"
}

func (u *UFWScanner) Interval() time.Duration {
	return 5 * time.Minute
}

func (u *UFWScanner) Scan(ctx context.Context) ([]Finding, error) {
	now := time.Now()

	newBlocks, err := u.readNewBlocks(now)
	if err != nil {
		return nil, fmt.Errorf("read kern.log: %w", err)
	}

	u.mu.Lock()
	u.blockTimes = append(u.blockTimes, newBlocks...)

	// Prune entries outside window.
	cutoff := now.Add(-u.window)
	pruned := u.blockTimes[:0]
	for _, ts := range u.blockTimes {
		if ts.After(cutoff) {
			pruned = append(pruned, ts)
		}
	}
	u.blockTimes = pruned
	count := len(u.blockTimes)
	u.mu.Unlock()

	if count >= u.threshold {
		return []Finding{{
			Scanner:   "ufw_block_rate",
			Message:   fmt.Sprintf("UFW blocked %d connections in last %s (threshold: %d)", count, u.window, u.threshold),
			Severity:  alert.SECURITY,
			Timestamp: now,
		}}, nil
	}

	return nil, nil
}

func (u *UFWScanner) readNewBlocks(ref time.Time) ([]time.Time, error) {
	f, err := os.Open(u.kernLogPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}

	u.mu.Lock()
	if info.Size() < u.lastOffset {
		u.lastOffset = 0 // log rotation
	}
	offset := u.lastOffset
	u.mu.Unlock()

	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}

	var timestamps []time.Time
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !containsUFWBlock(line) {
			continue
		}
		ts := parseAuthLogTimestamp(line, ref)
		if !ts.IsZero() {
			timestamps = append(timestamps, ts)
		}
	}

	newOffset, _ := f.Seek(0, io.SeekCurrent)
	u.mu.Lock()
	u.lastOffset = newOffset
	u.mu.Unlock()

	return timestamps, nil
}

// containsUFWBlock checks if a log line is a UFW BLOCK entry.
func containsUFWBlock(line string) bool {
	// kern.log UFW entries contain "[UFW BLOCK]"
	for i := 0; i <= len(line)-11; i++ {
		if line[i:i+11] == "[UFW BLOCK]" {
			return true
		}
	}
	return false
}
