package web

import (
	"sync"
	"time"
)

// throttler is a small in-memory failed-attempt limiter keyed by IP+email. It
// blunts credential stuffing and password guessing: after maxFails failures
// inside the window, the key is blocked until the window passes. A successful
// login resets it. In-memory is fine for a single instance; a multi-instance
// deployment would move this to shared storage.
type throttler struct {
	mu       sync.Mutex
	hits     map[string][]time.Time
	maxFails int
	window   time.Duration
}

func newThrottler() *throttler {
	return &throttler{hits: map[string][]time.Time{}, maxFails: 10, window: time.Minute}
}

func (t *throttler) recent(key string, now time.Time) []time.Time {
	kept := t.hits[key][:0]
	for _, ts := range t.hits[key] {
		if now.Sub(ts) < t.window {
			kept = append(kept, ts)
		}
	}
	t.hits[key] = kept
	return kept
}

func (t *throttler) blocked(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.recent(key, time.Now())) >= t.maxFails
}

func (t *throttler) fail(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if len(t.hits) > 10000 { // forget old addresses so this cannot grow without end
		for k := range t.hits {
			if len(t.recent(k, now)) == 0 {
				delete(t.hits, k)
			}
		}
	}
	t.recent(key, now)
	t.hits[key] = append(t.hits[key], now)
}

func (t *throttler) reset(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.hits, key)
}
