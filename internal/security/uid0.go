package security

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jiin/picky/internal/alert"
)

// UID0Scanner detects non-root accounts with UID 0 in /etc/passwd.
type UID0Scanner struct {
	passwdPath string

	mu      sync.Mutex
	alerted map[string]bool // usernames already reported
}

func NewUID0Scanner(passwdPath string) *UID0Scanner {
	if passwdPath == "" {
		passwdPath = "/host/etc/passwd"
	}
	return &UID0Scanner{
		passwdPath: passwdPath,
		alerted:    make(map[string]bool),
	}
}

func (u *UID0Scanner) Name() string {
	return "uid0"
}

func (u *UID0Scanner) Interval() time.Duration {
	return 5 * time.Minute
}

func (u *UID0Scanner) Scan(ctx context.Context) ([]Finding, error) {
	now := time.Now()

	users, err := findUID0Users(u.passwdPath)
	if err != nil {
		return nil, fmt.Errorf("parse passwd: %w", err)
	}

	var findings []Finding
	currentUsers := make(map[string]bool)

	for _, user := range users {
		currentUsers[user] = true

		u.mu.Lock()
		already := u.alerted[user]
		if !already {
			u.alerted[user] = true
		}
		u.mu.Unlock()

		if !already {
			findings = append(findings, Finding{
				Scanner:   "uid0_account",
				Message:   fmt.Sprintf("non-root account with UID 0 detected: %s", user),
				Severity:  alert.SECURITY,
				Timestamp: now,
			})
		}
	}

	// Clean up removed accounts so they re-alert if re-added.
	u.mu.Lock()
	for user := range u.alerted {
		if !currentUsers[user] {
			delete(u.alerted, user)
		}
	}
	u.mu.Unlock()

	return findings, nil
}

// findUID0Users parses /etc/passwd and returns non-root usernames with UID 0.
func findUID0Users(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var users []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		fields := strings.SplitN(line, ":", 4)
		if len(fields) < 4 {
			continue
		}
		username := fields[0]
		uid := fields[2]
		if uid == "0" && username != "root" {
			users = append(users, username)
		}
	}
	return users, scanner.Err()
}
