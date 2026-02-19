package security

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// GeoResult holds the geolocation data for an IP address.
type GeoResult struct {
	IP      string `json:"query"`
	Country string `json:"country"`
	Code    string `json:"countryCode"`
	City    string `json:"city"`
	ISP     string `json:"isp"`
	Status  string `json:"status"`
}

// GeoCache caches IP geolocation lookups to avoid repeated API calls.
type GeoCache struct {
	mu      sync.RWMutex
	entries map[string]geoCacheEntry
	ttl     time.Duration
	client  *http.Client
	baseURL string // overridable for testing; defaults to ip-api.com
}

type geoCacheEntry struct {
	result  GeoResult
	expires time.Time
}

// NewGeoCache creates a new geolocation cache with the given TTL.
func NewGeoCache(ttl time.Duration) *GeoCache {
	return &GeoCache{
		entries: make(map[string]geoCacheEntry),
		ttl:     ttl,
		client:  &http.Client{Timeout: 5 * time.Second},
		baseURL: "http://ip-api.com/json/",
	}
}

// Lookup returns the geolocation for an IP, using cache when available.
// Uses ip-api.com (free tier: 45 req/min).
func (c *GeoCache) Lookup(ip string) (GeoResult, error) {
	c.mu.RLock()
	entry, ok := c.entries[ip]
	c.mu.RUnlock()

	if ok && time.Now().Before(entry.expires) {
		return entry.result, nil
	}

	result, err := c.fetchGeo(ip)
	if err != nil {
		return GeoResult{}, err
	}

	now := time.Now()
	c.mu.Lock()
	c.entries[ip] = geoCacheEntry{
		result:  result,
		expires: now.Add(c.ttl),
	}
	// Evict expired entries to prevent unbounded growth.
	if len(c.entries) > 100 {
		for k, e := range c.entries {
			if now.After(e.expires) {
				delete(c.entries, k)
			}
		}
	}
	c.mu.Unlock()

	return result, nil
}

func (c *GeoCache) fetchGeo(ip string) (GeoResult, error) {
	resp, err := c.client.Get(c.baseURL + ip + "?fields=status,country,countryCode,city,isp,query")
	if err != nil {
		return GeoResult{}, fmt.Errorf("geo lookup %s: %w", ip, err)
	}
	defer resp.Body.Close()

	var result GeoResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return GeoResult{}, fmt.Errorf("geo decode %s: %w", ip, err)
	}

	if result.Status != "success" {
		return GeoResult{}, fmt.Errorf("geo lookup %s: status=%s", ip, result.Status)
	}

	return result, nil
}
