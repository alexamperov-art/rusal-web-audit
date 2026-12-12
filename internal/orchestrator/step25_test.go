package orchestrator

import (
	"context"
	"fmt"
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
		Status: model.StatusConfirmed, Severity: model.SeverityHigh, CVE: []string{"cve-1"}, CVSSv31: f64(7.5), CVSSSource: "NVD"}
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
	if len(m.CVE) != 1 || m.CVSSv31 == nil || *m.CVSSv31 != 7.5 || m.CVSSSource != "NVD" {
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

func TestDedupDifferentPortsNotMerged(t *testing.T) {
	mk := func(port int) model.Finding {
		return model.Finding{TargetURL: "u", Component: "tls", Title: "Просроченный сертификат", Port: port, Status: model.StatusConfirmed, Severity: model.SeverityHigh, Evidence: fmt.Sprintf("порт %d", port), Module: "tls_audit"}
	}
	out := DedupSort([]model.Finding{mk(443), mk(8443), mk(443)})
	if len(out) != 2 {
		t.Fatalf("находки на разных портах слиплись: %d", len(out))
	}
	if model.MakeFindingID("X", mk(443)) == model.MakeFindingID("X", mk(8443)) {
		t.Error("ID находок на разных портах совпали")
	}
}

func TestDedupDifferentCVENotMerged(t *testing.T) {
	a := model.Finding{TargetURL: "u", Component: "nginx", Title: "T", CVE: []string{"CVE-2021-1"}, CVSSv31: f64(5.0), Status: model.StatusPotential, Severity: model.SeverityMedium, Evidence: "a"}
	b := model.Finding{TargetURL: "u", Component: "nginx", Title: "T", CVE: []string{"CVE-2022-2"}, CVSSv31: f64(9.8), Status: model.StatusPotential, Severity: model.SeverityCritical, Evidence: "b"}
	out := DedupSort([]model.Finding{a, b})
	if len(out) != 2 {
		t.Fatalf("находки с разными CVE слиплись: %d", len(out))
	}
	for _, f := range out {
		if len(f.CVE) != 1 || f.CVSSv31 == nil {
			t.Errorf("CVE/CVSS перепутаны: %+v", f)
		}
		if f.CVE[0] == "CVE-2021-1" && *f.CVSSv31 != 5.0 || f.CVE[0] == "CVE-2022-2" && *f.CVSSv31 != 9.8 {
			t.Errorf("CVSS не соответствует CVE: %v %v", f.CVE, *f.CVSSv31)
		}
	}
	// тот же набор CVE в другом порядке/регистре — это один ключ
	c := model.Finding{TargetURL: "u", Component: "nginx", Title: "T", CVE: []string{"cve-2022-2", "CVE-2021-1"}, Evidence: "c"}
	d := model.Finding{TargetURL: "u", Component: "nginx", Title: "T", CVE: []string{"CVE-2021-1", "CVE-2022-2"}, Evidence: "d"}
	if got := DedupSort([]model.Finding{c, d}); len(got) != 1 {
		t.Errorf("одинаковые наборы CVE должны сливаться: %d", len(got))
	}
}

func TestJoinUniqueKeepsSubstrings(t *testing.T) {
	cases := []struct{ a, b, sep, want string }{
		{"Server: nginx/1.18.0", "Server: nginx", "\n---\n", "Server: nginx/1.18.0\n---\nServer: nginx"},
		{"Server: nginx", "Server: nginx/1.18.0", "\n---\n", "Server: nginx\n---\nServer: nginx/1.18.0"},
		{"http_baseline", "http", ", ", "http_baseline, http"},
		{"http", "http_baseline", ", ", "http, http_baseline"},
		{"tcp_banner, http", "http", ", ", "tcp_banner, http"},
		{"a", "a", ", ", "a"},
		{"a", "", ", ", "a"},
		{"", "b", ", ", "b"},
	}
	for _, c := range cases {
		if got := joinUnique(c.a, c.b, c.sep); got != c.want {
			t.Errorf("joinUnique(%q,%q)=%q, ожидали %q", c.a, c.b, got, c.want)
		}
	}
	// те же случаи через DedupSort: оба порядка
	for _, pair := range [][2]string{{"Server: nginx/1.18.0", "Server: nginx"}, {"Server: nginx", "Server: nginx/1.18.0"}} {
		out := DedupSort([]model.Finding{
			{TargetURL: "u", Component: "c", Title: "T", Evidence: pair[0], Module: "http_baseline"},
			{TargetURL: "u", Component: "c", Title: "T", Evidence: pair[1], Module: "http"},
		})
		if len(out) != 1 || !strings.Contains(out[0].Evidence, pair[0]+"\n---\n"+pair[1]) || out[0].Module != "http_baseline, http" {
			t.Errorf("подстрочные Evidence/Module потеряны: %q / %q", out[0].Evidence, out[0].Module)
		}
	}
}

func TestMergeKeepsDifferentVersions(t *testing.T) {
	a := model.Finding{TargetURL: "u", Component: "nginx", Title: "T", Version: "1.18.0", Severity: model.SeverityLow, Evidence: "ev-a"}
	b := model.Finding{TargetURL: "u", Component: "nginx", Title: "T", Version: "1.25.3", Severity: model.SeverityLow, Evidence: "ev-b"}
	out := DedupSort([]model.Finding{a, b})
	if len(out) != 1 || out[0].Version != "1.18.0" || !strings.Contains(out[0].Evidence, "Дополнительная версия: 1.25.3") {
		t.Errorf("вторая версия потеряна: %+v", out)
	}
	// одинаковые версии — без дописывания
	b.Version = "1.18.0"
	out = DedupSort([]model.Finding{a, b})
	if strings.Contains(out[0].Evidence, "Дополнительная версия") {
		t.Errorf("лишняя пометка версии: %q", out[0].Evidence)
	}
}
