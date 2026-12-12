package orchestrator

import (
	"context"
	"math"
	"sync"
	"testing"
	"time"

	"rusal-web-audit/internal/checks"
	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/scope"
)

func TestEffectiveRPSHardCap(t *testing.T) {
	if MaxRPS != 2.0 || DefaultRPS != 2.0 {
		t.Fatalf("MaxRPS=%v DefaultRPS=%v, ожидали 2.0", MaxRPS, DefaultRPS)
	}
	cases := []struct{ in, want float64 }{
		{0, 2}, {-1, 2}, {-100, 2}, {5, 2}, {2.5, 2}, {100, 2}, {math.Inf(1), 2},
		{2, 2}, {1.5, 1.5}, {0.5, 0.5},
	}
	for _, c := range cases {
		if got := EffectiveRPS(c.in); got != c.want {
			t.Errorf("EffectiveRPS(%v) = %v, ожидали %v", c.in, got, c.want)
		}
		if got := (Config{RPS: c.in}).withDefaults().RPS; got != c.want {
			t.Errorf("withDefaults(RPS=%v).RPS = %v, ожидали %v", c.in, got, c.want)
		}
	}
}

type slotRecorder struct {
	mu    *sync.Mutex
	times *[]time.Time
}

func (slotRecorder) Name() string { return "slots" }
func (s slotRecorder) Run(ctx context.Context, _ model.Target, cfg checks.Config) model.CheckResult {
	for i := 0; i < 3; i++ {
		_ = cfg.Wait(ctx)
		s.mu.Lock()
		*s.times = append(*s.times, time.Now())
		s.mu.Unlock()
	}
	return model.CheckResult{Module: "slots", Status: model.CheckOK}
}

// span возвращает время между первым и последним из 3 слотов.
func slotSpan(t *testing.T, times []time.Time) time.Duration {
	t.Helper()
	if len(times) != 3 {
		t.Fatalf("слотов %d, ожидали 3", len(times))
	}
	return times[2].Sub(times[0])
}

func TestRunTargetRPSClamped(t *testing.T) {
	tg, err := scope.ParseTarget("http://127.0.0.1:18099/", model.PortFilter{Mode: model.PortModeURLOnly})
	if err != nil {
		t.Fatal(err)
	}
	for _, rps := range []float64{0, -1, 5, 50} {
		var mu sync.Mutex
		var times []time.Time
		reg := checks.NewRegistry()
		reg.MustRegister(slotRecorder{mu: &mu, times: &times})
		_ = RunTarget(context.Background(), tg, Config{Registry: reg, RPS: rps, RequestTimeout: time.Second})
		// 2 req/s => 500 мс между слотами, 3 слота => >= ~1 с
		if span := slotSpan(t, times); span < 900*time.Millisecond {
			t.Errorf("RunTarget RPS=%v: 3 слота за %v, лимит не ограничен 2 req/s", rps, span)
		}
	}
}

func TestRunBatchRPSClamped(t *testing.T) {
	pf := model.PortFilter{Mode: model.PortModeURLOnly}
	t1, _ := scope.ParseTarget("http://127.0.0.1:1111/", pf)
	t2, _ := scope.ParseTarget("http://127.0.0.1:2222/", pf)
	for _, rps := range []float64{0, -1, 20} {
		var mu sync.Mutex
		var times []time.Time
		reg := checks.NewRegistry()
		reg.MustRegister(slotRecorder{mu: &mu, times: &times})
		_, _ = RunBatch(context.Background(), []model.Target{t1, t2}, "x", Config{Registry: reg, RPS: rps, Concurrency: 2, RequestTimeout: time.Second})
		// общий лимитер хоста: 6 слотов, 2 req/s => >= ~2.5 с
		if len(times) != 6 {
			t.Fatalf("слотов %d", len(times))
		}
		first, last := times[0], times[0]
		for _, x := range times {
			if x.Before(first) {
				first = x
			}
			if x.After(last) {
				last = x
			}
		}
		if span := last.Sub(first); span < 2250*time.Millisecond {
			t.Errorf("RunBatch RPS=%v: 6 слотов за %v, лимит не ограничен 2 req/s", rps, span)
		}
	}
}
