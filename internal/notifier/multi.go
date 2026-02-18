package notifier

import (
	"github.com/rs/zerolog/log"

	"github.com/jiin/picky/internal/alert"
)

// MultiNotifier sends alerts to multiple notifiers.
type MultiNotifier struct {
	notifiers []alert.Notifier
}

func NewMultiNotifier(notifiers ...alert.Notifier) *MultiNotifier {
	return &MultiNotifier{notifiers: notifiers}
}

func (m *MultiNotifier) Send(event alert.AlertEvent) error {
	var firstErr error
	for _, n := range m.notifiers {
		if err := n.Send(event); err != nil {
			log.Error().Err(err).Msg("notifier send failed")
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// SendReport sends a report to all notifiers that support it.
func (m *MultiNotifier) SendReport(subject, htmlBody string) error {
	var firstErr error
	for _, n := range m.notifiers {
		if sender, ok := n.(interface{ SendReport(string, string) error }); ok {
			if err := sender.SendReport(subject, htmlBody); err != nil {
				log.Error().Err(err).Msg("notifier send report failed")
				if firstErr == nil {
					firstErr = err
				}
			}
		}
	}
	return firstErr
}
