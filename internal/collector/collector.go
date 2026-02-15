package collector

import (
	"context"
	"time"
)

type Metric struct {
	Name      string
	Value     float64
	Unit      string
	Timestamp time.Time
}

type Collector interface {
	Name() string
	Collect(ctx context.Context) ([]Metric, error)
}
