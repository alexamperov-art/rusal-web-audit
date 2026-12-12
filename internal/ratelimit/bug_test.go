package ratelimit

import (
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"
)

// BUG-01: некорректные значения никогда не отключают ограничитель.
func TestSanitizeAndNewNeverUnlimited(t *testing.T) {
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 0, -1, -0.5, 100, 2.0000001} {
		if got := SanitizeRPS(bad); got != MaxRPS {
			t.Errorf("SanitizeRPS(%v)=%v, ожидалось %v", bad, got, MaxRPS)
		}
		l := New(bad)
		if l.CurrentRPS() != MaxRPS || l.interval <= 0 {
			t.Errorf("New(%v): rps=%v interval=%v — ограничитель отключён", bad, l.CurrentRPS(), l.interval)
		}
	}
	for _, ok := range []float64{0.25, 1, 2} {
		if SanitizeRPS(ok) != ok {
			t.Errorf("SanitizeRPS(%v) изменил допустимое значение", ok)
		}
	}
	// NaN реально притормаживает: два слота подряд разделены интервалом MaxRPS (500 мс)
	l := New(math.NaN())
	_ = l.Wait(context.Background())
	start := time.Now()
	_ = l.Wait(context.Background())
	if d := time.Since(start); d < 400*time.Millisecond {
		t.Errorf("лимитер с NaN не ограничивает скорость: %v", d)
	}
}

// BUG-02: пауза Retry-After, наступившая ПОСЛЕ того как горутина уже начала ждать, учитывается этой горутиной.
func TestBackoffAffectsAlreadyWaitingGoroutines(t *testing.T) {
	l := NewForTest(20) // 50 мс между слотами
	ctx := context.Background()
	_ = l.Wait(ctx)
	_ = l.Wait(ctx) // следующий слот ~50 мс вперёд
	done := make(chan time.Duration, 1)
	start := time.Now()
	go func() { _ = l.Wait(ctx); done <- time.Since(start) }()
	time.Sleep(10 * time.Millisecond) // горутина уже ждёт старого слота
	l.Backoff(400 * time.Millisecond)
	if d := <-done; d < 380*time.Millisecond {
		t.Errorf("ожидавшая горутина проигнорировала Retry-After: прошло %v", d)
	}
}

func TestPausedLimiterRejectsWhenContextBudgetTooShort(t *testing.T) {
	l := New(2)
	l.Backoff(5 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := l.Wait(ctx)
	var pe *PauseError
	if !errors.Is(err, ErrRetryAfterExceeded) || !errors.As(err, &pe) || pe.Remaining < 4*time.Second {
		t.Fatalf("ожидали PauseError, получили %v", err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Error("отказ должен быть немедленным, без ожидания таймаута")
	}
	// без дедлайна пауза в пределах MaxRetryAfter выдерживается полностью
	l2 := New(2)
	l2.Backoff(300 * time.Millisecond)
	start = time.Now()
	if err := l2.Wait(context.Background()); err != nil || time.Since(start) < 280*time.Millisecond {
		t.Errorf("пауза не выдержана: err=%v, %v", err, time.Since(start))
	}
}

func TestWaitSpacingUnderConcurrency(t *testing.T) {
	l := NewForTest(50) // 20 мс
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = l.Wait(context.Background()) }()
	}
	wg.Wait()
	if d := time.Since(start); d < 90*time.Millisecond {
		t.Errorf("6 параллельных слотов за %v — интервал не соблюдён", d)
	}
}

// Очередь честная: горутины, начавшие ждать раньше, получают слот раньше (нет голодания при конкуренции модулей за хост).
func TestWaitIsFIFO(t *testing.T) {
	l := NewForTest(50) // 20 мс
	_ = l.Wait(context.Background())
	var mu sync.Mutex
	var order []int
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = l.Wait(context.Background())
			mu.Lock()
			order = append(order, i)
			mu.Unlock()
		}(i)
		time.Sleep(3 * time.Millisecond)
	}
	wg.Wait()
	for i, v := range order {
		if v != i {
			t.Fatalf("нарушен порядок очереди: %v", order)
		}
	}
}
