// Package ratelimit — простой rate limiter с поддержкой context.
package ratelimit

import (
	"context"
	"sync"
	"time"
)

// Limiter равномерно выдаёт слоты с частотой rps в секунду.
type Limiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

// New создаёт лимитер. rps <= 0 означает «без ограничений».
func New(rps float64) *Limiter {
	l := &Limiter{}
	if rps > 0 {
		l.interval = time.Duration(float64(time.Second) / rps)
	}
	return l
}

// Wait блокируется до получения слота или отмены контекста.
func (l *Limiter) Wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l == nil || l.interval <= 0 {
		return nil
	}
	l.mu.Lock()
	now := time.Now()
	slot := l.next
	if slot.Before(now) {
		slot = now
	}
	l.next = slot.Add(l.interval)
	l.mu.Unlock()

	d := time.Until(slot)
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
