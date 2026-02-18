package collector

import (
	"context"
	"time"
)

type Metric struct {
	Name      string    `json:"name"`
	Value     float64   `json:"value"`
	Unit      string    `json:"unit"`
	Timestamp time.Time `json:"timestamp"`
}

type Collector interface {
	Name() string
	Collect(ctx context.Context) ([]Metric, error)
}
