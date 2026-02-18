package security

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jiin/picky/internal/alert"
)

// Known mining pool ports.
var miningPorts = map[int]bool{
	3333: true, 3334: true, 3335: true, 3336: true,
	4444: true, 5555: true, 5556: true,
	7777: true, 7778: true,
	8332: true, 8333: true, // Bitcoin
	8888: true, 8899: true,
	9999: true,
	14433: true, 14444: true,
	45560: true, 45700: true, // Monero
}

// NetworkScanner detects outbound connections to known mining pool ports
// by reading /proc/net/tcp and /proc/net/tcp6.
type NetworkScanner struct {
	procPath string // e.g. /host/proc

	mu      sync.Mutex
	alerted map[string]bool // "ip:port" -> already reported
}

func NewNetworkScanner(procPath string) *NetworkScanner {
	if procPath == "" {
		procPath = "/proc"
	}
	return &NetworkScanner{
		procPath: procPath,
		alerted:  make(map[string]bool),
	}
}

func (n *NetworkScanner) Name() string {
	return "network"
}

func (n *NetworkScanner) Interval() time.Duration {
	return 30 * time.Second
}

func (n *NetworkScanner) Scan(ctx context.Context) ([]Finding, error) {
	now := time.Now()
	var findings []Finding

	conns, err := n.readEstablishedConns()
	if err != nil {
		return nil, fmt.Errorf("read connections: %w", err)
	}

	currentConns := make(map[string]bool)

	for _, c := range conns {
		if !miningPorts[c.remotePort] {
			continue
		}

		key := fmt.Sprintf("%s:%d", c.remoteIP, c.remotePort)
		currentConns[key] = true

		n.mu.Lock()
		already := n.alerted[key]
		if !already {
			n.alerted[key] = true
		}
		n.mu.Unlock()

		if !already {
			findings = append(findings, Finding{
				Scanner:   "mining_pool_connection",
				Message:   fmt.Sprintf("outbound connection to suspected mining pool: %s (port %d)", c.remoteIP, c.remotePort),
				Severity:  alert.SECURITY,
				Timestamp: now,
			})
		}
	}

	// Clean up stale entries.
	n.mu.Lock()
	for key := range n.alerted {
		if !currentConns[key] {
			delete(n.alerted, key)
		}
	}
	n.mu.Unlock()

	return findings, nil
}

type connEntry struct {
	remoteIP   string
	remotePort int
}

func (n *NetworkScanner) readEstablishedConns() ([]connEntry, error) {
	var conns []connEntry

	for _, name := range []string{"net/tcp", "net/tcp6"} {
		path := filepath.Join(n.procPath, name)
		entries, err := parseProcNet(path)
		if err != nil {
			continue // File may not exist (e.g., no IPv6).
		}
		conns = append(conns, entries...)
	}

	return conns, nil
}

// parseProcNet parses /proc/net/tcp or /proc/net/tcp6 and returns
// established (state=01) connections with their remote address.
func parseProcNet(path string) ([]connEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var conns []connEntry
	scanner := bufio.NewScanner(f)
	scanner.Scan() // skip header

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		// fields[3] is connection state: "01" = ESTABLISHED
		if fields[3] != "01" {
			continue
		}

		// fields[2] is remote address in hex format: "ADDR:PORT"
		ip, port, err := parseHexAddr(fields[2])
		if err != nil {
			continue
		}

		// Skip loopback and unspecified addresses.
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.IsLoopback() || parsed.IsUnspecified() {
			continue
		}

		conns = append(conns, connEntry{remoteIP: ip, remotePort: port})
	}

	return conns, scanner.Err()
}

// parseHexAddr parses hex-encoded address from /proc/net/tcp.
// IPv4 format: "0100007F:0050" -> "127.0.0.1:80"
// IPv6 format: "00000000000000000000000001000000:0050"
func parseHexAddr(s string) (string, int, error) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return "", 0, fmt.Errorf("invalid address: %s", s)
	}

	portHex := parts[1]
	port64, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", 0, err
	}

	ipHex := parts[0]
	ip, err := hexToIP(ipHex)
	if err != nil {
		return "", 0, err
	}

	return ip, int(port64), nil
}

func hexToIP(h string) (string, error) {
	b, err := hex.DecodeString(h)
	if err != nil {
		return "", err
	}

	switch len(b) {
	case 4:
		// IPv4: bytes are in little-endian order.
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0]), nil
	case 16:
		// IPv6: 4 groups of 4 bytes, each group in little-endian.
		for i := 0; i < 16; i += 4 {
			b[i], b[i+3] = b[i+3], b[i]
			b[i+1], b[i+2] = b[i+2], b[i+1]
		}
		ip := net.IP(b)
		return ip.String(), nil
	default:
		return "", fmt.Errorf("unexpected address length: %d", len(b))
	}
}
