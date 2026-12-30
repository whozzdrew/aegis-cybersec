// Package limit enforces request rate per root domain and total requests per
// grant. State is process-wide, so parallel jobs for one domain share a bucket.
package limit

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"
)

var ErrBudget = errors.New("request budget for this grant is exhausted")

type bucket struct{ next time.Time }

type spend struct {
	used    int
	expires time.Time
}

type Limiter struct {
	mu      sync.Mutex
	maxRPS  float64
	buckets map[string]*bucket
	spends  map[string]*spend
}

func New(maxRPS float64) *Limiter {
	return &Limiter{maxRPS: maxRPS, buckets: map[string]*bucket{}, spends: map[string]*spend{}}
}

// Acquire charges one request to the grant and waits for its turn. Requests are
// evenly spaced rather than bursted: the point is to be unnoticeable.
func (l *Limiter) Acquire(ctx context.Context, key string, rps float64, grantID string, budget int, exp time.Time) error {
	rps = math.Min(rps, l.maxRPS)
	now := time.Now()

	l.mu.Lock()
	l.sweep(now)
	s := l.spends[grantID]
	if s == nil {
		s = &spend{expires: exp}
		l.spends[grantID] = s
	}
	if s.used >= budget {
		l.mu.Unlock()
		return ErrBudget
	}
	s.used++
	b := l.buckets[key]
	if b == nil {
		b = &bucket{}
		l.buckets[key] = b
	}
	at := b.next
	if at.Before(now) {
		at = now
	}
	b.next = at.Add(time.Duration(float64(time.Second) / rps))
	l.mu.Unlock()

	t := time.NewTimer(time.Until(at))
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *Limiter) sweep(now time.Time) {
	for k, s := range l.spends {
		if now.After(s.expires) {
			delete(l.spends, k)
		}
	}
	for k, b := range l.buckets {
		if now.Sub(b.next) > time.Minute {
			delete(l.buckets, k)
		}
	}
}
