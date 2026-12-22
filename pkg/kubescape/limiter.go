package kubescape

import (
	"context"
	"sync"
	"time"
)

// RateLimiter is one explicit shared token bucket for all upstream calls.
type RateLimiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
	now    func() time.Time
}

func NewRateLimiter(rate float64, burst int) *RateLimiter {
	if rate <= 0 {
		rate = 1
	}
	if burst < 1 {
		burst = 1
	}
	return &RateLimiter{
		rate: rate, burst: float64(burst), tokens: float64(burst),
		last: time.Now(), now: time.Now,
	}
}

func (l *RateLimiter) Wait(ctx context.Context) error {
	for {
		l.mu.Lock()
		now := l.now()
		elapsed := now.Sub(l.last).Seconds()
		if elapsed > 0 {
			l.tokens += elapsed * l.rate
			if l.tokens > l.burst {
				l.tokens = l.burst
			}
			l.last = now
		}
		if l.tokens >= 1 {
			l.tokens -= 1
			l.mu.Unlock()
			return nil
		}
		needDur := time.Duration(((1 - l.tokens) / l.rate) * float64(time.Second))
		l.mu.Unlock()
		if needDur < time.Millisecond {
			needDur = time.Millisecond
		}
		t := time.NewTimer(needDur)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// ByteSemaphore reserves bounded concurrent decode memory.
type ByteSemaphore struct {
	mu    sync.Mutex
	used  int64
	limit int64
	wait  chan struct{}
}

func NewByteSemaphore(limit int64) *ByteSemaphore {
	if limit <= 0 {
		limit = 64 << 20
	}
	return &ByteSemaphore{limit: limit, wait: make(chan struct{})}
}

func (s *ByteSemaphore) Acquire(ctx context.Context, n int64) error {
	if n <= 0 {
		return nil
	}
	for {
		s.mu.Lock()
		if s.used+n <= s.limit {
			s.used += n
			s.mu.Unlock()
			return nil
		}
		ch := s.wait
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

func (s *ByteSemaphore) Release(n int64) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	s.used -= n
	if s.used < 0 {
		s.used = 0
	}
	close(s.wait)
	s.wait = make(chan struct{})
	s.mu.Unlock()
}
