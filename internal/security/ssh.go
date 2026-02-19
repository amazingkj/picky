package security

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/jiin/picky/internal/alert"
)

// SSHScanner monitors authorized_keys integrity, system file integrity, and SSH login failures.
type SSHScanner struct {
	authLogPath      string
	homeDirs         []string // e.g. ["/host/home", "/host/root"]
	watchUserFiles   []string
	systemWatchFiles []string // e.g. ["/host/etc/passwd", "/host/etc/shadow"]
	failThreshold    int
	failWindow       time.Duration
	allowedCountries []string // country codes allowed for SSH login (empty = no restriction)
	geoCache         *GeoCache
	whitelistNets    []*net.IPNet // CIDR networks to exclude from SSH login alerts

	mu         sync.Mutex
	knownFiles map[string]fileState // file path -> state

	logMu      sync.Mutex
	lastOffset int64 // track auth.log read position
	failBuffer []time.Time
	knownIPs   map[string]bool // IPs seen in successful SSH logins
}

func NewSSHScanner(authLogPath string, watchUserFiles []string, systemWatchFiles []string, failThreshold int, failWindow time.Duration, allowedCountries []string, geoCache *GeoCache, whitelistIPs []string) *SSHScanner {
	var nets []*net.IPNet
	for _, entry := range whitelistIPs {
		if !strings.Contains(entry, "/") {
			// Bare IP — convert to /32 or /128.
			ip := net.ParseIP(entry)
			if ip == nil {
				log.Warn().Str("ip", entry).Msg("ssh: invalid whitelist IP, skipping")
				continue
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		} else {
			_, cidr, err := net.ParseCIDR(entry)
			if err != nil {
				log.Warn().Str("cidr", entry).Err(err).Msg("ssh: invalid whitelist CIDR, skipping")
				continue
			}
			nets = append(nets, cidr)
		}
	}
	if len(nets) > 0 {
		log.Info().Int("count", len(nets)).Msg("ssh: whitelist networks loaded")
	}

	return &SSHScanner{
		authLogPath:      authLogPath,
		homeDirs:         []string{"/host/home", "/host/root"},
		watchUserFiles:   watchUserFiles,
		systemWatchFiles: systemWatchFiles,
		failThreshold:    failThreshold,
		failWindow:       failWindow,
		allowedCountries: allowedCountries,
		geoCache:         geoCache,
		whitelistNets:    nets,
		knownFiles:       make(map[string]fileState),
		knownIPs:         make(map[string]bool),
	}
}

// isWhitelistedIP checks if an IP is in any of the configured whitelist CIDR ranges.
func (s *SSHScanner) isWhitelistedIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, n := range s.whitelistNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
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

	sysFindings := s.checkSystemFiles()
	findings = append(findings, sysFindings...)

	loginFindings, err := s.checkLogins()
	if err != nil {
		log.Debug().Err(err).Msg("ssh: login check failed")
	} else {
		findings = append(findings, loginFindings...)
	}

	return findings, nil
}

// checkSystemFiles monitors system files like /etc/passwd and /etc/shadow for changes.
func (s *SSHScanner) checkSystemFiles() []Finding {
	var findings []Finding
	now := time.Now()

	for _, path := range s.systemWatchFiles {
		s.mu.Lock()
		known, exists := s.knownFiles[path]
		s.mu.Unlock()

		var knownPtr *fileState
		if exists {
			knownPtr = &known
		}

		newState, changed, err := checkFileChanged(path, knownPtr)
		if err != nil {
			continue
		}

		s.mu.Lock()
		s.knownFiles[path] = newState
		s.mu.Unlock()

		if changed {
			findings = append(findings, Finding{
				Scanner:   "system_file_tamper",
				Message:   fmt.Sprintf("system file modified: %s (hash changed)", path),
				Severity:  alert.SECURITY,
				Timestamp: now,
			})
		}
	}

	return findings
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

			s.mu.Lock()
			known, exists := s.knownFiles[path]
			s.mu.Unlock()

			var knownPtr *fileState
			if exists {
				knownPtr = &known
			}

			newState, changed, err := checkFileChanged(path, knownPtr)
			if err != nil {
				continue
			}

			s.mu.Lock()
			s.knownFiles[path] = newState
			s.mu.Unlock()

			if changed {
				findings = append(findings, Finding{
					Scanner:   "ssh_key_tamper",
					Message:   fmt.Sprintf("file modified: %s (hash changed)", path),
					Severity:  alert.SECURITY,
					Timestamp: now,
				})
			}
		}
	}

	return findings, nil
}

// isAllowedCountry checks if a country code is in the allowed list.
func (s *SSHScanner) isAllowedCountry(code string) bool {
	code = strings.ToUpper(code)
	for _, c := range s.allowedCountries {
		if strings.ToUpper(c) == code {
			return true
		}
	}
	return false
}

// logEntry represents a parsed auth.log line.
type logEntry struct {
	ts       time.Time
	isFail   bool
	isAccept bool
	ip       string
	user     string
}

func (s *SSHScanner) checkLogins() ([]Finding, error) {
	now := time.Now()
	var findings []Finding

	entries, err := s.readNewLogEntries(now)
	if err != nil {
		return nil, err
	}

	s.logMu.Lock()

	// Process failures.
	for _, e := range entries {
		if e.isFail {
			s.failBuffer = append(s.failBuffer, e.ts)
		}
	}
	cutoff := now.Add(-s.failWindow)
	pruned := s.failBuffer[:0]
	for _, ts := range s.failBuffer {
		if ts.After(cutoff) {
			pruned = append(pruned, ts)
		}
	}
	s.failBuffer = pruned
	failCount := len(s.failBuffer)

	s.logMu.Unlock()

	if failCount >= s.failThreshold {
		findings = append(findings, Finding{
			Scanner:   "ssh_login_failure",
			Message:   fmt.Sprintf("SSH login failures: %d in last %s (threshold: %d)", failCount, s.failWindow, s.failThreshold),
			Severity:  alert.SECURITY,
			Timestamp: now,
		})
	}

	// Process successful logins from new IPs.
	for _, e := range entries {
		if !e.isAccept || e.ip == "" {
			continue
		}

		// Skip whitelisted IPs (e.g. health check from CI/CD).
		if s.isWhitelistedIP(e.ip) {
			log.Debug().Str("ip", e.ip).Str("user", e.user).Msg("ssh: whitelisted IP login, skipping alert")
			continue
		}

		s.logMu.Lock()
		known := s.knownIPs[e.ip]
		if !known {
			s.knownIPs[e.ip] = true
		}
		s.logMu.Unlock()

		// Geo lookup for all successful logins (checks allowed countries).
		var geoInfo string
		if s.geoCache != nil {
			if geo, err := s.geoCache.Lookup(e.ip); err == nil {
				geoInfo = fmt.Sprintf(" [%s, %s, %s]", geo.Country, geo.City, geo.ISP)

				// Alert if country not in allowed list.
				if len(s.allowedCountries) > 0 && !s.isAllowedCountry(geo.Code) {
					findings = append(findings, Finding{
						Scanner:   "ssh_geo_violation",
						Severity:  alert.SECURITY,
						Message:   fmt.Sprintf("SSH login from disallowed country: %s (%s) IP: %s (user: %s)", geo.Country, geo.Code, e.ip, e.user),
						Timestamp: e.ts,
					})
				}
			}
		}

		if !known {
			msg := fmt.Sprintf("SSH login from new IP: %s%s", e.ip, geoInfo)
			if e.user != "" {
				msg = fmt.Sprintf("SSH login from new IP: %s (user: %s)%s", e.ip, e.user, geoInfo)
			}
			findings = append(findings, Finding{
				Scanner:   "ssh_login_success",
				Message:   msg,
				Severity:  alert.SECURITY,
				Timestamp: e.ts,
			})
		}
	}

	return findings, nil
}

// readNewLogEntries reads auth.log from the last offset and returns parsed log entries.
func (s *SSHScanner) readNewLogEntries(ref time.Time) ([]logEntry, error) {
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
	if info.Size() < s.lastOffset {
		s.lastOffset = 0
	}
	offset := s.lastOffset
	s.logMu.Unlock()

	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}

	var entries []logEntry
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()

		isFail := strings.Contains(line, "Failed password") || strings.Contains(line, "authentication failure")
		isAccept := strings.Contains(line, "Accepted ")

		if !isFail && !isAccept {
			continue
		}

		ts := parseAuthLogTimestamp(line, ref)
		if ts.IsZero() {
			continue
		}

		entry := logEntry{ts: ts, isFail: isFail, isAccept: isAccept}
		if isAccept {
			entry.ip = extractIP(line)
			entry.user = extractUser(line)
		}
		entries = append(entries, entry)
	}

	newOffset, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return entries, fmt.Errorf("seek offset: %w", err)
	}
	s.logMu.Lock()
	s.lastOffset = newOffset
	s.logMu.Unlock()

	return entries, nil
}

// extractIP extracts an IP address from an auth.log line like "Accepted publickey for user from 1.2.3.4 port 22".
func extractIP(line string) string {
	idx := strings.Index(line, " from ")
	if idx == -1 {
		return ""
	}
	rest := line[idx+6:]
	spaceIdx := strings.IndexByte(rest, ' ')
	if spaceIdx == -1 {
		return rest
	}
	return rest[:spaceIdx]
}

// extractUser extracts the username from an auth.log line like "Accepted publickey for user from ...".
func extractUser(line string) string {
	idx := strings.Index(line, " for ")
	if idx == -1 {
		return ""
	}
	rest := line[idx+5:]
	spaceIdx := strings.IndexByte(rest, ' ')
	if spaceIdx == -1 {
		return rest
	}
	return rest[:spaceIdx]
}

// parseAuthLogTimestamp parses syslog timestamps like "Feb 15 10:30:45" or "Feb  5 09:00:01".
// Uses the reference time's year and location since syslog doesn't include year or timezone.
// Handles year-wrap: if the parsed timestamp is more than 24 hours ahead of ref, it's from the previous year.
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
	ts, err := time.ParseInLocation("Jan 2 15:04:05", tsStr, ref.Location())
	if err != nil {
		return time.Time{}
	}

	// Construct full timestamp with ref's year.
	result := time.Date(ref.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, ref.Location())

	// Year-wrap detection: if log entry appears to be in the future (e.g. Dec log read in Jan),
	// it's from the previous year.
	if result.After(ref.Add(24 * time.Hour)) {
		result = result.AddDate(-1, 0, 0)
	}

	return result
}

// fileState holds a file's mtime and hash for change detection.
type fileState struct {
	mtime time.Time
	hash  string
}

// checkFileChanged checks if a file has changed compared to its known state.
// Uses mtime as a fast-path: only computes SHA256 when mtime differs.
// Returns the new state, whether the file changed, and any error.
func checkFileChanged(path string, known *fileState) (fileState, bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return fileState{}, false, err
	}

	mtime := info.ModTime()

	// Fast-path: if mtime hasn't changed, skip hash computation.
	if known != nil && mtime.Equal(known.mtime) {
		return *known, false, nil
	}

	// Mtime changed (or first check) — compute hash.
	hash, err := fileHash(path)
	if err != nil {
		return fileState{}, false, err
	}

	newState := fileState{mtime: mtime, hash: hash}

	// First time seeing this file — not a "change".
	if known == nil {
		return newState, false, nil
	}

	return newState, hash != known.hash, nil
}

func fileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
