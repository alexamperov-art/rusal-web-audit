package ratelimit

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestBackoffHalvesRateDownToFloor(t *testing.T) {
	l := New(2)
	want := []float64{1, 0.5, 0.25, 0.25, 0.25}
	for i, w := range want {
		info := l.Backoff(0)
		if info.NewRPS != w || l.CurrentRPS() != w {
			t.Errorf("шаг %d: rps=%v info=%v, ожидалось %v", i, l.CurrentRPS(), info.NewRPS, w)
		}
	}
	if l.BackoffEvents() != len(want) {
		t.Errorf("events=%d", l.BackoffEvents())
	}
}

func TestBackoffNeverExceedsMaxRPS(t *testing.T) {
	l := New(2)
	l.Backoff(0)
	if l.CurrentRPS() > MaxRPS {
		t.Errorf("rps=%v > MaxRPS", l.CurrentRPS())
	}
	// backoff только снижает: повторные вызовы не увеличивают скорость
	prev := l.CurrentRPS()
	for i := 0; i < 3; i++ {
		l.Backoff(0)
		if l.CurrentRPS() > prev {
			t.Errorf("скорость выросла: %v -> %v", prev, l.CurrentRPS())
		}
		prev = l.CurrentRPS()
	}
}

func TestBackoffRetryAfterPauseAndCap(t *testing.T) {
	l := New(2)
	info := l.Backoff(1 * time.Second)
	if info.Pause != time.Second || info.Capped {
		t.Errorf("info=%+v", info)
	}
	start := time.Now()
	if err := l.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 900*time.Millisecond {
		t.Errorf("пауза Retry-After не выдержана: %v", d)
	}

	// пауза сверх MaxRetryAfter НЕ сокращается: Wait отказывает (ErrRetryAfterExceeded), а не ждёт меньше, чем просит сервер
	l2 := New(2)
	info = l2.Backoff(10 * time.Minute)
	if info.Pause != 10*time.Minute || !info.Capped || info.RetryAfter != 10*time.Minute {
		t.Errorf("Retry-After сверх предела: %+v", info)
	}
	if err := l2.Wait(context.Background()); !errors.Is(err, ErrRetryAfterExceeded) {
		t.Errorf("ожидали ErrRetryAfterExceeded, получили %v", err)
	}
	if l2.PauseRejections() != 1 {
		t.Errorf("PauseRejections=%d", l2.PauseRejections())
	}
	// отрицательное значение не создаёт паузу
	if info := New(2).Backoff(-time.Second); info.Pause != 0 {
		t.Errorf("отрицательный Retry-After: %+v", info)
	}
}

func TestBackoffUnlimitedLimiterOnlyPauses(t *testing.T) {
	l := NewForTest(0)
	info := l.Backoff(50 * time.Millisecond)
	if info.NewRPS != 0 || l.CurrentRPS() != 0 {
		t.Errorf("лимитер без ограничений не должен получать скорость: %+v", info)
	}
	start := time.Now()
	_ = l.Wait(context.Background())
	if time.Since(start) < 40*time.Millisecond {
		t.Error("пауза не выдержана")
	}
	var nilL *Limiter
	nilL.Backoff(time.Second) // не паникует
	_ = nilL.Wait(context.Background())
}

func TestBackoffSlowsSubsequentSlots(t *testing.T) {
	l := New(2)
	l.Backoff(0) // 1 req/s
	ctx := context.Background()
	_ = l.Wait(ctx)
	start := time.Now()
	_ = l.Wait(ctx)
	if d := time.Since(start); d < 900*time.Millisecond {
		t.Errorf("после снижения до 1 req/s интервал %v < 1s", d)
	}
}

func TestBackoffConcurrent(t *testing.T) {
	l := New(2)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				l.Backoff(0)
				_ = l.CurrentRPS()
			}
		}()
	}
	wg.Wait()
	if l.CurrentRPS() != MinBackoffRPS || l.BackoffEvents() != 400 {
		t.Errorf("rps=%v events=%d", l.CurrentRPS(), l.BackoffEvents())
	}
}
