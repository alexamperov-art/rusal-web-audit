package orchestrator

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"rusal-web-audit/internal/checks"
	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/scope"
)

// BUG-01: единая строгая проверка + «безопасное приведение» никогда не возвращают NaN/0/значение выше потолка.
func TestValidateRPSStrict(t *testing.T) {
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 0, -1, 2.0000001, 5, 1e9} {
		if ValidateRPS(bad) == nil {
			t.Errorf("ValidateRPS(%v) должен возвращать ошибку", bad)
		}
	}
	for _, ok := range []float64{0.01, 0.25, 1, 2} {
		if err := ValidateRPS(ok); err != nil {
			t.Errorf("ValidateRPS(%v): %v", ok, err)
		}
	}
	if got := EffectiveRPS(math.NaN()); got != DefaultRPS {
		t.Errorf("EffectiveRPS(NaN)=%v, ожидалось %v", got, DefaultRPS)
	}
	if got := (Config{RPS: math.NaN()}).withDefaults().RPS; got != DefaultRPS {
		t.Errorf("withDefaults(NaN).RPS=%v", got)
	}
}

type fetchTwice struct{}

func (fetchTwice) Name() string { return "fetch2" }
func (fetchTwice) Run(ctx context.Context, tg model.Target, cfg checks.Config) model.CheckResult {
	res := model.CheckResult{Module: "fetch2", Status: model.CheckOK, Findings: []model.Finding{}, Services: []model.ServiceInfo{}}
	for i := 0; i < 2; i++ {
		if err := cfg.Wait(ctx); err != nil {
			break
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, tg.NormalizedURL, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			break
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			cfg.Limiter.Backoff(10 * time.Minute) // как note429: сервер просит паузу 10 минут
		}
		resp.Body.Close()
	}
	return res
}

// BUG-02: если пауза Retry-After не укладывается в бюджет, следующий запрос НЕ выполняется, а модуль получает
// partial + ограничение (а не «ok» с пустым результатом).
func TestRetryAfterBeyondBudgetBecomesLimitation(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Retry-After", "600")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	tg, err := scope.ParseTarget(srv.URL, model.PortFilter{Mode: model.PortModeURLOnly})
	if err != nil {
		t.Fatal(err)
	}
	reg := checks.NewRegistry()
	reg.MustRegister(fetchTwice{})
	rep := RunTarget(context.Background(), tg, Config{Registry: reg, RPS: 2, RequestTimeout: time.Second, ModuleTimeout: 5 * time.Second})
	if hits != 1 {
		t.Errorf("после 429 с Retry-After: 600 запрос не должен повторяться: обращений %d", hits)
	}
	if len(rep.CheckResults) != 1 || rep.CheckResults[0].Status != model.CheckPartial {
		t.Fatalf("ожидался partial: %+v", rep.CheckResults)
	}
	if !strings.Contains(rep.CheckResults[0].Limitation, "Retry-After") {
		t.Errorf("нет ограничения про Retry-After: %q", rep.CheckResults[0].Limitation)
	}
}
