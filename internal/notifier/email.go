package notifier

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/jiin/picky/internal/alert"
	"github.com/jiin/picky/internal/config"
)

const smtpDialTimeout = 10 * time.Second

type EmailNotifier struct {
	cfg          config.EmailConfig
	hostname     string
	warnOnce     sync.Once
}

func NewEmailNotifier(emailCfg config.EmailConfig) *EmailNotifier {
	return &EmailNotifier{
		cfg:      emailCfg,
		hostname: "picky",
	}
}

func (e *EmailNotifier) SetHostname(hostname string) {
	e.hostname = hostname
}

func (e *EmailNotifier) Send(event alert.AlertEvent) error {
	if e.cfg.Username == "" || e.cfg.Password == "" {
		e.warnOnce.Do(func() {
			log.Warn().Msg("email not configured, skipping notifications")
		})
		return nil
	}
	if len(e.cfg.To) == 0 {
		return nil
	}

	subject := buildSubject(e.hostname, event)
	body, err := buildBody(e.hostname, event)
	if err != nil {
		return fmt.Errorf("build email body: %w", err)
	}

	msg := buildMessage(e.cfg.From, e.cfg.To, subject, body)
	return sendMail(e.cfg, msg)
}

// SendReport sends a custom HTML report email (implements scheduler.ReportSender).
func (e *EmailNotifier) SendReport(subject, htmlBody string) error {
	if e.cfg.Username == "" || e.cfg.Password == "" {
		return nil
	}
	if len(e.cfg.To) == 0 {
		return nil
	}

	msg := buildMessage(e.cfg.From, e.cfg.To, subject, htmlBody)
	return sendMail(e.cfg, msg)
}

// sanitizeHeader strips CR and LF characters to prevent SMTP header injection.
func sanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return s
}

func buildMessage(from string, to []string, subject, htmlBody string) string {
	sanitizedTo := make([]string, len(to))
	for i, addr := range to {
		sanitizedTo[i] = sanitizeHeader(addr)
	}

	var sb strings.Builder
	sb.WriteString("From: " + sanitizeHeader(from) + "\r\n")
	sb.WriteString("To: " + strings.Join(sanitizedTo, ", ") + "\r\n")
	sb.WriteString("Subject: " + sanitizeHeader(subject) + "\r\n")
	sb.WriteString("MIME-Version: 1.0\r\n")
	sb.WriteString("Content-Type: text/html; charset=\"UTF-8\"\r\n")
	sb.WriteString("\r\n")
	sb.WriteString(htmlBody)
	return sb.String()
}

func sendMail(cfg config.EmailConfig, msg string) error {
	addr := net.JoinHostPort(cfg.SMTPHost, fmt.Sprintf("%d", cfg.SMTPPort))

	auth := smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.SMTPHost)

	conn, err := net.DialTimeout("tcp", addr, smtpDialTimeout)
	if err != nil {
		return fmt.Errorf("dial smtp: %w", err)
	}

	client, err := smtp.NewClient(conn, cfg.SMTPHost)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp client: %w", err)
	}
	defer client.Close()

	tlsConfig := &tls.Config{ServerName: cfg.SMTPHost}
	if err := client.StartTLS(tlsConfig); err != nil {
		return fmt.Errorf("starttls: %w", err)
	}

	if err := client.Auth(auth); err != nil {
		return fmt.Errorf("smtp auth: %w", err)
	}

	if err := client.Mail(cfg.From); err != nil {
		return fmt.Errorf("smtp mail: %w", err)
	}

	for _, to := range cfg.To {
		if err := client.Rcpt(to); err != nil {
			return fmt.Errorf("smtp rcpt %s: %w", to, err)
		}
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		w.Close()
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}

	if err := client.Quit(); err != nil {
		return fmt.Errorf("smtp quit: %w", err)
	}
	return nil
}
