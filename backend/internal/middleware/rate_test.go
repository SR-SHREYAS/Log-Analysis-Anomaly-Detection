package middleware

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
)

func TestRateLimitConcurrentEnforcementAndExpiry(t *testing.T) {
	r := NewRateLimiter(config.RateLimit{Attempts: 5, Window: time.Minute})
	start := time.Now()
	clock := func() time.Time { return start }
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if r.retryAfter("one-identity", clock) == 0 {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if allowed.Load() != 5 {
		t.Fatalf("allowed %d concurrent requests", allowed.Load())
	}
	start = start.Add(20 * time.Second)
	if wait := r.retryAfter("one-identity", clock); wait != 40*time.Second {
		t.Fatalf("unexpected retry wait %v", wait)
	}
	start = start.Add(40 * time.Second)
	if wait := r.retryAfter("one-identity", clock); wait != 0 {
		t.Fatalf("rejected requests extended the window: %v", wait)
	}
}

func TestRateLimitBoundedStorage(t *testing.T) {
	r := newRateLimiter(config.RateLimit{Attempts: 2, Window: time.Minute}, 2)
	start := time.Now()
	clock := func() time.Time { return start }
	if r.retryAfter("first", clock) != 0 || r.retryAfter("second", clock) != 0 {
		t.Fatal("could not store initial entries")
	}
	if r.retryAfter("third", clock) != time.Minute || len(r.buckets) != 2 || r.order.Len() != 2 {
		t.Fatal("at capacity, rate limiter admitted or retained another identity")
	}
	if r.retryAfter("first", clock) != 0 || r.retryAfter("first", clock) == 0 {
		t.Fatal("existing bucket did not keep enforcing limits at capacity")
	}
	start = start.Add(time.Minute)
	if r.retryAfter("third", clock) != 0 || len(r.buckets) != 1 || r.order.Len() != 1 {
		t.Fatal("expired buckets were not reclaimed")
	}
}
