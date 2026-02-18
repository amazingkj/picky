package security

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newTestGeoServer(result GeoResult) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(result)
	}))
}

func TestGeoCache_Lookup(t *testing.T) {
	srv := newTestGeoServer(GeoResult{
		IP:      "1.2.3.4",
		Country: "South Korea",
		Code:    "KR",
		City:    "Seoul",
		ISP:     "KT",
		Status:  "success",
	})
	defer srv.Close()

	cache := NewGeoCache(time.Hour)
	cache.baseURL = srv.URL + "/"

	result, err := cache.Lookup("1.2.3.4")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Code != "KR" {
		t.Errorf("country code = %q, want KR", result.Code)
	}
	if result.City != "Seoul" {
		t.Errorf("city = %q, want Seoul", result.City)
	}

	// Second lookup should hit cache (no server call).
	srv.Close()
	result2, err := cache.Lookup("1.2.3.4")
	if err != nil {
		t.Fatalf("cached lookup: %v", err)
	}
	if result2.Code != "KR" {
		t.Errorf("cached: code = %q, want KR", result2.Code)
	}
}

func TestGeoCache_Expiry(t *testing.T) {
	srv := newTestGeoServer(GeoResult{
		IP:     "1.2.3.4",
		Code:   "US",
		Status: "success",
	})
	defer srv.Close()

	cache := NewGeoCache(1 * time.Millisecond)
	cache.baseURL = srv.URL + "/"

	// Populate cache.
	cache.mu.Lock()
	cache.entries["1.2.3.4"] = geoCacheEntry{
		result:  GeoResult{Code: "KR", Status: "success"},
		expires: time.Now().Add(-time.Second), // already expired
	}
	cache.mu.Unlock()

	// Expired entry should re-fetch and get US from server.
	result, err := cache.Lookup("1.2.3.4")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Code != "US" {
		t.Errorf("code = %q, want US (re-fetched)", result.Code)
	}
}

func TestSSHScanner_IsAllowedCountry(t *testing.T) {
	s := &SSHScanner{allowedCountries: []string{"KR", "JP"}}

	tests := []struct {
		code string
		want bool
	}{
		{"KR", true},
		{"kr", true},
		{"JP", true},
		{"US", false},
		{"CN", false},
	}
	for _, tt := range tests {
		got := s.isAllowedCountry(tt.code)
		if got != tt.want {
			t.Errorf("isAllowedCountry(%q) = %v, want %v", tt.code, got, tt.want)
		}
	}
}
