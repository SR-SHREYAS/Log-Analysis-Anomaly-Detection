package middleware

import (
	"container/list"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
)

const maxRateKeys = 10000

type rateBucket struct {
	key     string
	expires time.Time
	count   int
}

type RateLimiter struct {
	mu       sync.Mutex
	policy   config.RateLimit
	capacity int
	buckets  map[string]*rateBucket
	order    list.List
}

func NewRateLimiter(policy config.RateLimit) *RateLimiter {
	return newRateLimiter(policy, maxRateKeys)
}

func newRateLimiter(policy config.RateLimit, capacity int) *RateLimiter {
	return &RateLimiter{policy: policy, capacity: capacity, buckets: make(map[string]*rateBucket)}
}

func (r *RateLimiter) RetryAfter(key string) int {
	return secondsCeiling(r.retryAfter(key, time.Now))
}

// retryAfter consumes one attempt. A denied attempt never extends an existing window.
func (r *RateLimiter) retryAfter(key string, clock func() time.Time) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := clock()
	for front := r.order.Front(); front != nil; front = r.order.Front() {
		bucket := front.Value.(*rateBucket)
		if now.Before(bucket.expires) {
			break
		}
		delete(r.buckets, bucket.key)
		r.order.Remove(front)
	}

	bucket, found := r.buckets[key]
	if !found {
		if len(r.buckets) == r.capacity {
			return r.order.Front().Value.(*rateBucket).expires.Sub(now)
		}
		bucket = &rateBucket{key: key, expires: now.Add(r.policy.Window)}
		r.buckets[key] = bucket
		r.order.PushBack(bucket)
	}
	if bucket.count >= r.policy.Attempts {
		return bucket.expires.Sub(now)
	}
	bucket.count++
	return 0
}

func (r *RateLimiter) Allow(c *gin.Context, key, operation string) bool {
	retry := r.retryAfter(key, time.Now)
	if retry <= 0 {
		return true
	}
	c.Header("Retry-After", strconv.Itoa(secondsCeiling(retry)))
	AuthEvent(c, operation, "RATE_LIMITED")
	Abort(c, RateLimited)
	return false
}

func (r *RateLimiter) ByIP(operation string) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Use only the transport peer, even if another route configures Gin proxies.
		host, _, _ := net.SplitHostPort(c.Request.RemoteAddr)
		key := "unknown"
		if addr, err := netip.ParseAddr(host); err == nil {
			key = addr.WithZone("").Unmap().String()
		}
		if r.Allow(c, key, operation) {
			c.Next()
		}
	}
}

func secondsCeiling(duration time.Duration) int {
	seconds := duration / time.Second
	if duration%time.Second != 0 {
		seconds++
	}
	return int(seconds)
}
