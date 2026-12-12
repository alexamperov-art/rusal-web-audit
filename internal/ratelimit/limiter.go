// Package ratelimit — простой rate limiter с поддержкой context и адаптивным снижением скорости при HTTP 429.
package ratelimit

import (
	"context"
	"sync"
	"time"
)

// Ограничения адаптивного backoff (подэтап 6.1).
const (
	// MinBackoffRPS — нижняя граница скорости после снижений (запросов в секунду).
	MinBackoffRPS = 0.25
	// MaxRetryAfter — потолок паузы по Retry-After: не зависаем навечно из-за огромного значения.
	MaxRetryAfter = 30 * time.Second
	// MaxRPS — жёсткий потолок скорости сканера: backoff никогда не поднимает скорость выше него
	// (если исходная скорость лимитера была ниже, потолком служит она).
	MaxRPS = 2.0
)

// Limiter равномерно выдаёт слоты с частотой rps в секунду.
type Limiter struct {
	mu       sync.Mutex
	interval time.Duration
	base     float64 // исходная скорость (0 — без ограничений)
	cur      float64 // текущая скорость после снижений
	next     time.Time
	events   int
}

// New создаёт лимитер. rps <= 0 означает «без ограничений».
func New(rps float64) *Limiter {
	l := &Limiter{}
	if rps > 0 {
		l.base, l.cur = rps, rps
		l.interval = time.Duration(float64(time.Second) / rps)
	}
	return l
}

// Wait блокируется до получения слота или отмены контекста.
func (l *Limiter) Wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l == nil {
		return nil
	}
	l.mu.Lock()
	now := time.Now()
	slot := l.next
	if slot.Before(now) {
		slot = now
	}
	if l.interval <= 0 && !slot.After(now) {
		l.mu.Unlock()
		return nil // без ограничений и без активной паузы Retry-After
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

// BackoffInfo — результат одного срабатывания адаптивного снижения скорости.
type BackoffInfo struct {
	OldRPS     float64
	NewRPS     float64
	Pause      time.Duration // фактически выдержанная пауза (Retry-After, не более MaxRetryAfter)
	RetryAfter time.Duration // запрошенная сервером пауза
	Capped     bool          // пауза была ограничена потолком MaxRetryAfter
	Events     int           // сколько раз срабатывал backoff у этого лимитера
}

// Backoff вызывается при получении HTTP 429 Too Many Requests: текущая скорость снижается вдвое
// (но не ниже MinBackoffRPS и никогда не выше MaxRPS), а следующий слот откладывается на retryAfter
// (не более MaxRetryAfter). Метод потокобезопасен. Для nil-лимитера и лимитера без ограничений
// скорость не меняется, но пауза по Retry-After соблюдается.
func (l *Limiter) Backoff(retryAfter time.Duration) BackoffInfo {
	if retryAfter < 0 {
		retryAfter = 0
	}
	info := BackoffInfo{RetryAfter: retryAfter, Pause: retryAfter}
	if info.Pause > MaxRetryAfter {
		info.Pause, info.Capped = MaxRetryAfter, true
	}
	if l == nil {
		return info
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events++
	info.Events = l.events
	if l.base > 0 {
		info.OldRPS = l.cur
		nw := l.cur / 2
		if nw < MinBackoffRPS {
			nw = MinBackoffRPS
		}
		if nw > l.base {
			nw = l.base
		}
		if nw > MaxRPS {
			nw = MaxRPS
		}
		l.cur = nw
		l.interval = time.Duration(float64(time.Second) / nw)
		info.NewRPS = nw
	}
	if info.Pause > 0 {
		until := time.Now().Add(info.Pause)
		if l.next.Before(until) {
			l.next = until
		}
	}
	return info
}

// CurrentRPS — текущая скорость лимитера (0 — без ограничений или nil).
func (l *Limiter) CurrentRPS() float64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cur
}

// BackoffEvents — сколько раз срабатывал backoff.
func (l *Limiter) BackoffEvents() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.events
}
