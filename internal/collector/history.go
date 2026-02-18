package collector

import (
	"sync"
	"time"
)

// Sample is a single timestamped metric value.
type Sample struct {
	Timestamp time.Time `json:"t"`
	Value     float64   `json:"v"`
}

// MetricStore stores rolling metric history in ring buffers.
type MetricStore struct {
	mu       sync.RWMutex
	buffers  map[string]*ringBuffer
	capacity int
}

// NewMetricStore creates a store with the given capacity per metric.
// For 24h at 10s intervals, use capacity 8640.
func NewMetricStore(capacity int) *MetricStore {
	return &MetricStore{
		buffers:  make(map[string]*ringBuffer),
		capacity: capacity,
	}
}

// Record adds a metric sample to the history.
func (s *MetricStore) Record(m Metric) {
	s.mu.Lock()
	rb, ok := s.buffers[m.Name]
	if !ok {
		rb = newRingBuffer(s.capacity)
		s.buffers[m.Name] = rb
	}
	s.mu.Unlock()

	rb.Add(Sample{Timestamp: m.Timestamp, Value: m.Value})
}

// History returns the recorded samples for a metric, oldest first.
func (s *MetricStore) History(name string) []Sample {
	s.mu.RLock()
	rb, ok := s.buffers[name]
	s.mu.RUnlock()
	if !ok {
		return nil
	}
	return rb.Slice()
}

// AllHistory returns history for all metrics.
func (s *MetricStore) AllHistory() map[string][]Sample {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make(map[string][]Sample, len(s.buffers))
	for name, rb := range s.buffers {
		out[name] = rb.Slice()
	}
	return out
}

// ringBuffer is a fixed-size circular buffer of Samples.
type ringBuffer struct {
	mu    sync.Mutex
	data  []Sample
	head  int
	count int
	cap   int
}

func newRingBuffer(capacity int) *ringBuffer {
	return &ringBuffer{
		data: make([]Sample, capacity),
		cap:  capacity,
	}
}

func (rb *ringBuffer) Add(s Sample) {
	rb.mu.Lock()
	rb.data[rb.head] = s
	rb.head = (rb.head + 1) % rb.cap
	if rb.count < rb.cap {
		rb.count++
	}
	rb.mu.Unlock()
}

func (rb *ringBuffer) Slice() []Sample {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	if rb.count == 0 {
		return nil
	}

	out := make([]Sample, rb.count)
	start := (rb.head - rb.count + rb.cap) % rb.cap
	for i := 0; i < rb.count; i++ {
		out[i] = rb.data[(start+i)%rb.cap]
	}
	return out
}
