package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestLimiterSpacing(t *testing.T) {
	l := NewForTest(50) // 20 мс между слотами
	start := time.Now()
	for i := 0; i < 5; i++ {
		if err := l.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 70*time.Millisecond {
		t.Errorf("5 слотов за %v — лимитер не работает", d)
	}
}

func TestLimiterUnlimitedAndNil(t *testing.T) {
	var nl *Limiter
	if err := nl.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := NewForTest(0).Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestLimiterContextCancel(t *testing.T) {
	l := New(0.5) // 2 секунды между слотами
	_ = l.Wait(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := l.Wait(ctx); err == nil {
		t.Fatal("ожидали ошибку контекста")
	}
	if time.Since(start) > time.Second {
		t.Error("Wait не прервался по контексту")
	}
	cctx, c2 := context.WithCancel(context.Background())
	c2()
	if err := NewForTest(0).Wait(cctx); err == nil {
		t.Error("отменённый контекст должен давать ошибку")
	}
}
