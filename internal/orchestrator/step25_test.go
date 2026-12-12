package orchestrator

import (
	"context"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"rusal-web-audit/internal/checks"
	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/scope"
)

func f64(v float64) *float64 { return &v }

func TestDedupMergesEvidenceStatusSeverity(t *testing.T) {
	a := model.Finding{TargetURL: "u", Component: "nginx", Title: "T", Module: "http_baseline", Evidence: "ev-A",
		Status: model.StatusPotential, Severity: model.SeverityLow, CVE: []string{"CVE-1"}}
	b := model.Finding{TargetURL: "u", Component: "nginx", Title: "T", Module: "tcp_banner", Evidence: "ev-B",
		Status: model.StatusConfirmed, Severity: model.SeverityHigh, CVE: []string{"CVE-1", "CVE-2"}, CVSSv31: f64(7.5), CVSSSource: "NVD"}
	dup := a // полный дубль: Evidence не должен задваиваться
	out := DedupSort([]model.Finding{a, b, dup})
	if len(out) != 1 {
		t.Fatalf("ожидали 1 находку, получили %d", len(out))
	}
	m := out[0]
	if !strings.Contains(m.Evidence, "ev-A") || !strings.Contains(m.Evidence, "ev-B") || !strings.Contains(m.Evidence, "\n---\n") {
		t.Errorf("свидетельства потеряны: %q", m.Evidence)
	}
	if strings.Count(m.Evidence, "ev-A") != 1 {
		t.Errorf("свидетельство задвоено: %q", m.Evidence)
	}
	if m.Module != "http_baseline, tcp_banner" {
		t.Errorf("модули: %q", m.Module)
	}
	if m.Status != model.StatusConfirmed || m.Severity != model.SeverityHigh {
		t.Errorf("status=%s severity=%s", m.Status, m.Severity)
	}
	if len(m.CVE) != 2 || m.CVSSv31 == nil || *m.CVSSv31 != 7.5 || m.CVSSSource != "NVD" {
		t.Errorf("CVE/CVSS: %+v %v", m.CVE, m.CVSSv31)
	}
	// обратный порядок: более строгий статус у менее критичной находки тоже сохраняется
	out = DedupSort([]model.Finding{
		{TargetURL: "u", Component: "c", Title: "T", Status: model.StatusConfirmed, Severity: model.SeverityLow, Evidence: "x", Module: "m1"},
		{TargetURL: "u", Component: "c", Title: "T", Status: model.StatusPotential, Severity: model.SeverityMedium, Evidence: "y", Module: "m2"},
	})
	if out[0].Status != model.StatusConfirmed || out[0].Severity != model.SeverityMedium {
		t.Errorf("обратный порядок: %s %s", out[0].Status, out[0].Severity)
	}
}

// waitCheck фиксирует моменты получения слотов у общего лимитера.
type waitCheck struct {
	mu    *sync.Mutex
	times *[]time.Time
}

func (waitCheck) Name() string { return "waiter" }
func (w waitCheck) Run(ctx context.Context, _ model.Target, cfg checks.Config) model.CheckResult {
	for i := 0; i < 3; i++ {
		if err := cfg.Wait(ctx); err != nil {
			return model.CheckResult{Module: "waiter", Status: model.CheckError, Error: err.Error()}
		}
		w.mu.Lock()
		*w.times = append(*w.times, time.Now())
		w.mu.Unlock()
	}
	return model.CheckResult{Module: "waiter", Status: model.CheckOK}
}

func TestRunBatchSharedHostLimiter(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	reg := checks.NewRegistry()
	reg.MustRegister(waitCheck{mu: &mu, times: &times})
	pf := model.PortFilter{Mode: model.PortModeURLOnly}
	t1, _ := scope.ParseTarget("http://127.0.0.1:1111/", pf)
	t2, _ := scope.ParseTarget("http://127.0.0.1:2222/", pf)
	// RPS=20 -> 50 мс между слотами. 6 слотов на общем лимитере => не меньше ~250 мс суммарно.
	_, _ = RunBatch(context.Background(), []model.Target{t1, t2}, "x", Config{Registry: reg, RPS: 20, Concurrency: 2, RequestTimeout: time.Second})
	if len(times) != 6 {
		t.Fatalf("слотов %d", len(times))
	}
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	span := times[5].Sub(times[0])
	if span < 225*time.Millisecond {
		t.Errorf("лимитер не общий по хосту: 6 слотов уложились в %v (ожидали >= 225мс)", span)
	}
}

type latePartial struct{}

func (latePartial) Name() string { return "late" }
func (latePartial) Run(ctx context.Context, tg model.Target, _ checks.Config) model.CheckResult {
	<-ctx.Done()
	time.Sleep(150 * time.Millisecond) // уже после дедлайна, но в пределах grace
	return model.CheckResult{Module: "late", Status: model.CheckPartial, Limitation: "частично",
		Findings: []model.Finding{{TargetURL: tg.NormalizedURL, Component: "c", Title: "kept", Severity: model.SeverityLow, Status: model.StatusInfo}}}
}

func TestRunModuleKeepsLatePartialResult(t *testing.T) {
	reg := checks.NewRegistry()
	reg.MustRegister(latePartial{})
	tg, _ := scope.ParseTarget("http://127.0.0.1:1/", model.PortFilter{Mode: model.PortModeURLOnly})
	rep := RunTarget(context.Background(), tg, Config{Registry: reg, RequestTimeout: time.Second, ModuleTimeout: 100 * time.Millisecond})
	if len(rep.CheckResults) != 1 || rep.CheckResults[0].Status != model.CheckPartial || len(rep.Findings) != 1 {
		t.Fatalf("частичный результат затёрт: %+v", rep.CheckResults)
	}
	if rep.Status != model.TargetPartial {
		t.Errorf("статус цели %s", rep.Status)
	}
}
