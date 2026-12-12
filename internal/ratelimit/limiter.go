// Package ratelimit — rate limiter с поддержкой context и адаптивным снижением скорости при HTTP 429.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

// Ограничения адаптивного backoff (подэтап 6.1).
const (
	// MinBackoffRPS — нижняя граница скорости после снижений (запросов в секунду).
	MinBackoffRPS = 0.25
	// MaxRetryAfter — предел паузы по Retry-After, которую сканер готов выдержать. Более длинная пауза НЕ сокращается
	// (это нарушило бы требование сервера): запросы к хосту прекращаются с ошибкой ErrRetryAfterExceeded.
	MaxRetryAfter = 30 * time.Second
	// MaxRPS — жёсткий потолок скорости сканера: backoff никогда не поднимает скорость выше него
	// (если исходная скорость лимитера была ниже, потолком служит она).
	MaxRPS = 2.0
)

// ErrRetryAfterExceeded — сервер потребовал паузу (Retry-After), которая не укладывается ни в MaxRetryAfter,
// ни в срок контекста: запрос не выполняется, вызывающий модуль обязан зафиксировать ограничение, а не делать вывод.
var ErrRetryAfterExceeded = errors.New("пауза Retry-After сервера не укладывается в допустимый бюджет времени")

// PauseError — подробности ErrRetryAfterExceeded.
type PauseError struct{ Remaining time.Duration }

func (e *PauseError) Error() string {
	return fmt.Sprintf("%v: сервер просит подождать ещё %s", ErrRetryAfterExceeded, e.Remaining.Round(time.Second))
}

func (e *PauseError) Unwrap() error { return ErrRetryAfterExceeded }

// Limiter равномерно выдаёт слоты с частотой rps в секунду.
type Limiter struct {
	mu       sync.Mutex
	interval time.Duration
	base     float64   // исходная скорость (0 — без ограничений, только NewForTest)
	cur      float64   // текущая скорость после снижений
	next     time.Time // не раньше этого момента можно занять следующий слот
	pause    time.Time // не раньше этого момента (Retry-After) запросы запрещены
	gen      uint64    // номер редакции расписания: растёт при каждом Backoff, делая прежние резервы недействительными
	events   int
	rejected int // сколько раз Wait отказал из-за паузы Retry-After (ErrRetryAfterExceeded)
}

// SanitizeRPS приводит запрошенную скорость к безопасной: NaN, ±Inf и значения <= 0 дают MaxRPS,
// значения выше MaxRPS урезаются до MaxRPS. Ограничитель никогда не отключается из-за некорректного числа.
func SanitizeRPS(rps float64) float64 {
	if math.IsNaN(rps) || rps <= 0 || rps > MaxRPS { // +Inf > MaxRPS, -Inf <= 0
		return MaxRPS
	}
	return rps
}

// New создаёт лимитер с безопасной скоростью (см. SanitizeRPS): ограничитель включён всегда.
func New(rps float64) *Limiter { return newLimiter(SanitizeRPS(rps)) }

// NewForTest создаёт лимитер без потолка MaxRPS; rps <= 0 или NaN — «без ограничений». ТОЛЬКО для тестов.
func NewForTest(rps float64) *Limiter {
	if math.IsNaN(rps) || math.IsInf(rps, 0) || rps <= 0 {
		return &Limiter{}
	}
	return newLimiter(rps)
}

func newLimiter(rps float64) *Limiter {
	l := &Limiter{base: rps, cur: rps}
	l.interval = time.Duration(float64(time.Second) / rps)
	return l
}

// Wait блокируется до получения слота или отмены контекста. Слот резервируется сразу при вызове (очередь честная, FIFO по
// времени резервирования), а после пробуждения расписание сверяется заново: пауза Retry-After и снижение скорости (Backoff),
// наступившие пока горутина ждала, сбрасывают прежние резервы, и горутина резервирует слот по новому расписанию.
// Если пауза сервера не укладывается в MaxRetryAfter или в срок контекста — возвращается *PauseError без ожидания.
func (l *Limiter) Wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l == nil {
		return nil
	}
	for {
		slot, gen, err := l.reserve(ctx)
		if err != nil {
			return err
		}
		if d := time.Until(slot); d > 0 {
			t := time.NewTimer(d)
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			}
		}
		l.mu.Lock()
		changed := l.gen != gen
		l.mu.Unlock()
		if !changed {
			return nil
		}
	}
}

// reserve занимает ближайший свободный слот (с учётом паузы) либо отказывает, если пауза не укладывается в бюджет.
func (l *Limiter) reserve(ctx context.Context) (time.Time, uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if rem := l.pause.Sub(now); rem > 0 {
		if dl, ok := ctx.Deadline(); rem > MaxRetryAfter || (ok && now.Add(rem).After(dl)) {
			l.rejected++
			return time.Time{}, l.gen, &PauseError{Remaining: rem}
		}
	}
	slot := now
	if l.next.After(slot) {
		slot = l.next
	}
	if l.pause.After(slot) {
		slot = l.pause
	}
	if l.interval > 0 {
		l.next = slot.Add(l.interval)
	}
	return slot, l.gen, nil
}

// BackoffInfo — результат одного срабатывания адаптивного снижения скорости.
type BackoffInfo struct {
	OldRPS     float64
	NewRPS     float64
	Pause      time.Duration // пауза, которую лимитер обязуется выдержать (= Retry-After, без сокращения)
	RetryAfter time.Duration // запрошенная сервером пауза
	Capped     bool          // пауза превышает MaxRetryAfter: запросы к хосту будут прекращены (ErrRetryAfterExceeded)
	Events     int           // сколько раз срабатывал backoff у этого лимитера
}

// Backoff вызывается при получении HTTP 429 Too Many Requests: текущая скорость снижается вдвое
// (но не ниже MinBackoffRPS и никогда не выше MaxRPS), а запросы откладываются на retryAfter — полностью, без
// сокращения. Метод потокобезопасен; новое расписание подхватывают и уже ожидающие Wait. Для nil-лимитера и лимитера
// без ограничений скорость не меняется.
func (l *Limiter) Backoff(retryAfter time.Duration) BackoffInfo {
	if retryAfter < 0 {
		retryAfter = 0
	}
	info := BackoffInfo{RetryAfter: retryAfter, Pause: retryAfter, Capped: retryAfter > MaxRetryAfter}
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
	// прежние резервы слотов недействительны: ожидающие горутины после пробуждения резервируют слот заново по новому расписанию
	l.gen++
	if l.interval > 0 {
		l.next = time.Now().Add(l.interval)
	}
	if retryAfter > 0 {
		if until := time.Now().Add(retryAfter); l.pause.Before(until) {
			l.pause = until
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

// PauseRejections — сколько запросов не выполнено, потому что пауза Retry-After сервера не укладывается в бюджет.
func (l *Limiter) PauseRejections() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rejected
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
