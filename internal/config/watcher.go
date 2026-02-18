package config

import (
	"context"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/rs/zerolog/log"
)

// Watcher monitors config.yaml for changes and calls OnReload with the new config.
type Watcher struct {
	path     string
	onChange func(*Config)
	mu       sync.Mutex
}

func NewWatcher(path string, onChange func(*Config)) *Watcher {
	return &Watcher{path: path, onChange: onChange}
}

// Run watches the config file until ctx is cancelled.
func (w *Watcher) Run(ctx context.Context) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		log.Error().Err(err).Msg("config watcher: failed to create fsnotify watcher")
		return
	}
	defer watcher.Close()

	if err := watcher.Add(w.path); err != nil {
		log.Error().Err(err).Str("path", w.path).Msg("config watcher: failed to watch file")
		return
	}

	log.Info().Str("path", w.path).Msg("config watcher started")

	// Debounce rapid file writes (editors often do write+rename).
	var debounceTimer *time.Timer

	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}
			if event.Op&(fsnotify.Write|fsnotify.Create) == 0 {
				continue
			}
			// Debounce: wait 500ms after last write before reloading.
			w.mu.Lock()
			if debounceTimer != nil {
				debounceTimer.Stop()
			}
			debounceTimer = time.AfterFunc(500*time.Millisecond, func() {
				w.reload()
			})
			w.mu.Unlock()

		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			log.Error().Err(err).Msg("config watcher error")
		}
	}
}

func (w *Watcher) reload() {
	cfg, err := LoadConfig(w.path)
	if err != nil {
		log.Error().Err(err).Msg("config reload failed, keeping current config")
		return
	}
	log.Info().Msg("config reloaded successfully")
	w.onChange(cfg)
}
