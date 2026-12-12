package orchestrator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rusal-web-audit/internal/checks"
	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/report"
	"rusal-web-audit/internal/scope"
	"rusal-web-audit/internal/targets"
)

func tgt(t *testing.T, raw string) model.Target {
	t.Helper()
	x, err := scope.ParseTarget(raw, model.PortFilter{Mode: model.PortModeURLOnly})
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// Интеграционный тест: файл целей -> пакетный прогон -> отдельные и сводные отчёты.
func TestBatchIntegration(t *testing.T) {
	weak := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/8.5")
		w.Header().Set("X-Powered-By", "ASP.NET")
		w.Header().Set("Content-Type", "text/html")
	}))
	defer weak.Close()
	strong := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		w.Header().Set("Content-Type", "text/html")
	}))
	defer strong.Close()
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	dir := t.TempDir()
	list := filepath.Join(dir, "targets.txt")
	content := "# тестовые цели\n" + weak.URL + "\n" + strong.URL + "\n" + deadURL + "\n" + weak.URL + "/\nftp://bad\n"
	if err := os.WriteFile(list, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	pf := model.PortFilter{Mode: model.PortModeURLOnly}
	tl, loadErrs, err := targets.LoadFromFile(list, pf)
	if err != nil {
		t.Fatal(err)
	}
	if len(tl) != 3 || len(loadErrs) != 1 {
		t.Fatalf("цели=%d ошибки=%d", len(tl), len(loadErrs))
	}

	// Все три цели — на 127.0.0.1, а лимитер общий на хост и ограничен 2 rps: запросов на цель теперь
	// больше (template_audit), поэтому бюджет модулей увеличен, чтобы тест не зависел от очереди лимитера.
	cfg := Config{RequestTimeout: 5 * time.Second, RPS: 100, Concurrency: 2, PortFilter: pf}
	reports, summary := RunBatch(context.Background(), tl, list, cfg)
	if len(reports) != 3 {
		t.Fatalf("отчётов %d", len(reports))
	}
	if summary.TotalTargets != 3 || summary.SucceededTargets != 3 || summary.FailedTargets != 0 {
		t.Fatalf("сводка: %+v", summary)
	}
	if reports[0].Status != model.TargetOK && reports[0].Status != model.TargetPartial {
		t.Errorf("weak: %s", reports[0].Status)
	}
	// «Сильный» сервер чист для http_baseline; остальные модули (tls_audit: цель по HTTP, http_security:
	// нет Referrer-Policy/Permissions-Policy) вправе давать свои находки.
	strongBaseline := 0
	for _, f := range reports[1].Findings {
		if f.Module == "http_baseline" {
			strongBaseline++
		}
	}
	if len(reports[0].Findings) == 0 || strongBaseline != 0 {
		t.Errorf("находки: weak=%d strong(http_baseline)=%d", len(reports[0].Findings), strongBaseline)
	}
	// http_baseline не смог получить ответ, но tcp_banner отработал (порт закрыт) — graceful degradation: partial.
	if reports[2].Status != model.TargetPartial || len(reports[2].Limitations) == 0 {
		t.Errorf("недоступная цель: %+v", reports[2].Status)
	}
	found := false
	for _, l := range reports[2].Limitations {
		if strings.Contains(l, "http_baseline: ошибка") {
			found = true
		}
	}
	if !found {
		t.Errorf("причина недоступности не записана: %v", reports[2].Limitations)
	}
	if len(reports[2].Services) != 0 {
		t.Errorf("закрытый порт не должен попадать в службы: %+v", reports[2].Services)
	}
	// Сортировка: критичность по убыванию.
	for i := 1; i < len(reports[0].Findings); i++ {
		if reports[0].Findings[i-1].Severity.Weight() < reports[0].Findings[i].Severity.Weight() {
			t.Error("находки не отсортированы по критичности")
		}
	}
	if len(summary.TopPriorities) == 0 {
		t.Error("нет приоритетов")
	}

	out := filepath.Join(dir, "reports")
	for _, r := range reports {
		if _, err := report.WriteTarget(out, r); err != nil {
			t.Fatal(err)
		}
	}
	summary.Limitations = append(summary.Limitations, "строка пропущена при загрузке: "+loadErrs[0].String())
	if _, err := report.WriteSummary(out, summary); err != nil {
		t.Fatal(err)
	}
	for _, r := range reports {
		for _, ext := range []string{".json", ".md", ".html"} {
			p := filepath.Join(out, r.Target.Slug()+ext)
			if st, err := os.Stat(p); err != nil || st.Size() == 0 {
				t.Errorf("нет отчёта %s", p)
			}
		}
	}
	read := func(n string) string {
		b, err := os.ReadFile(filepath.Join(out, n))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	md, html, js := read("summary.md"), read("summary.html"), read("summary.json")
	for _, want := range []string{weak.URL, strong.URL, deadURL, "Приоритеты устранения", "Ограничения"} {
		if !strings.Contains(md, want) {
			t.Errorf("summary.md не содержит %q", want)
		}
		if !strings.Contains(html, want) {
			t.Errorf("summary.html не содержит %q", want)
		}
	}
	if !strings.Contains(html, "<style>") || strings.Contains(html, "http://fonts") || strings.Contains(html, "<script src") {
		t.Error("HTML должен быть самодостаточным")
	}
	var parsed model.SummaryReport
	if err := json.Unmarshal([]byte(js), &parsed); err != nil || parsed.TotalTargets != 3 || len(parsed.Targets) != 3 {
		t.Errorf("summary.json: %v %+v", err, parsed.TotalTargets)
	}
	if !strings.Contains(read(reports[0].Target.Slug()+".html"), "Раскрытие версии ПО") {
		t.Error("в HTML цели нет находки")
	}
}

type panicCheck struct{}

func (panicCheck) Name() string { return "boom" }
func (panicCheck) Run(context.Context, model.Target, checks.Config) model.CheckResult {
	panic("тестовая паника")
}

type hangCheck struct{}

func (hangCheck) Name() string { return "hang" }
func (hangCheck) Run(ctx context.Context, _ model.Target, _ checks.Config) model.CheckResult {
	time.Sleep(5 * time.Second) // игнорирует контекст
	return model.CheckResult{Module: "hang", Status: model.CheckOK}
}

type dupCheck struct{}

func (dupCheck) Name() string { return "dup" }
func (dupCheck) Run(_ context.Context, t model.Target, _ checks.Config) model.CheckResult {
	mk := func(sev model.Severity) model.Finding {
		return model.Finding{TargetURL: t.NormalizedURL, Component: "c", Title: "same", Severity: sev, Status: model.StatusConfirmed}
	}
	return model.CheckResult{Module: "dup", Status: model.CheckOK, Findings: []model.Finding{mk(model.SeverityLow), mk(model.SeverityHigh)}}
}

func TestGracefulDegradation(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ok.Close()
	// Реестр из http_baseline и тестовых модулей: при жёстком лимите <= 2 req/s шесть модулей
	// по умолчанию ждали бы слоты лимитера дольше тестового таймаута модуля 300 мс.
	reg := checks.NewRegistry()
	reg.MustRegister(checks.HTTPBaseline{})
	reg.MustRegister(panicCheck{})
	reg.MustRegister(hangCheck{})
	reg.MustRegister(dupCheck{})

	start := time.Now()
	rep := RunTarget(context.Background(), tgt(t, ok.URL), Config{Registry: reg, RequestTimeout: time.Second, ModuleTimeout: 300 * time.Millisecond, RPS: 100})
	if time.Since(start) > 3*time.Second {
		t.Error("таймаут модуля не сработал")
	}
	status := map[string]string{}
	for _, c := range rep.CheckResults {
		status[c.Module] = c.Status
	}
	if status["http_baseline"] != model.CheckOK && status["http_baseline"] != model.CheckPartial {
		t.Errorf("http_baseline: %v", status)
	}
	if status["boom"] != model.CheckError || status["hang"] != model.CheckError {
		t.Errorf("ожидали error для boom/hang: %v", status)
	}
	if rep.Status != model.TargetPartial {
		t.Errorf("статус цели %s", rep.Status)
	}
	if len(rep.Limitations) < 2 {
		t.Errorf("ограничения: %v", rep.Limitations)
	}
	// Дедупликация: остаётся находка с более высокой критичностью.
	n := 0
	for _, f := range rep.Findings {
		if f.Title == "same" {
			n++
			if f.Severity != model.SeverityHigh {
				t.Errorf("оставлена не самая критичная: %s", f.Severity)
			}
		}
	}
	if n != 1 {
		t.Errorf("дубликатов: %d", n)
	}
}

func TestCancelledContext(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ok.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep := RunTarget(ctx, tgt(t, ok.URL), Config{RequestTimeout: time.Second, RPS: 100})
	if rep.Status != model.TargetFailed {
		t.Errorf("статус %s", rep.Status)
	}
}
