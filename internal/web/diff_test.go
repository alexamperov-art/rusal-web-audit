package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
)

func fx(id, title, mod string, port int, sev model.Severity) model.Finding {
	return model.Finding{ID: id, Title: title, Module: mod, Port: port, Severity: sev, Status: model.StatusPotential,
		Component: "synthetic", Evidence: "ev " + id, Recommendation: "fix " + id, ObservedAt: time.Now().UTC()}
}

// writeFixtureRun создаёт на диске завершённый запуск (run.json + summary.json + <slug>.json) на синтетических данных.
func writeFixtureRun(t *testing.T, dir, id string, status string, withSummary bool, targets map[string][]model.Finding) {
	t.Helper()
	rd := filepath.Join(dir, "runs", id)
	if err := os.MkdirAll(rd, 0o755); err != nil {
		t.Fatal(err)
	}
	run := Run{ID: id, Status: status, CreatedAt: time.Now().UTC(), Total: len(targets), Done: len(targets), Counts: map[model.Severity]int{}}
	sum := model.SummaryReport{TotalTargets: len(targets), Targets: []model.TargetSummaryRow{}}
	for url, fs := range targets {
		var host string
		fmt.Sscanf(strings.TrimPrefix(url, "http://"), "%s", &host)
		host = strings.TrimSuffix(strings.Split(host, ":")[0], "/")
		tg := model.Target{RawURL: url, NormalizedURL: url, Scheme: "http", Host: host, TargetPort: 80}
		slug := tg.Slug()
		run.Targets = append(run.Targets, TargetProgress{URL: url, Slug: slug, Status: "ok", Modules: map[string]string{}})
		sum.Targets = append(sum.Targets, model.TargetSummaryRow{URL: url, Host: host, Port: 80, Status: "ok", ReportSlug: slug})
		tr := model.TargetReport{Target: tg, Status: "ok", Findings: fs}
		b, _ := json.Marshal(tr)
		if err := os.WriteFile(filepath.Join(rd, slug+".json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rb, _ := json.Marshal(run)
	_ = os.WriteFile(filepath.Join(rd, runFile), rb, 0o644)
	if withSummary {
		sb, _ := json.Marshal(sum)
		_ = os.WriteFile(filepath.Join(rd, "summary.json"), sb, 0o644)
	}
}

func (e *env) diff(q string) (int, []byte) {
	resp, b := e.do(http.MethodGet, "/api/diff"+q, nil, "")
	return resp.StatusCode, b
}

func TestDiffInvalidIDsAndNotFound(t *testing.T) {
	dir := t.TempDir()
	writeFixtureRun(t, dir, "20260101-000000-aaaaaaaa", StatusDone, true, map[string][]model.Finding{"http://a.example.test/": nil})
	writeFixtureRun(t, dir, "20260101-000001-bbbbbbbb", StatusInterrupted, false, map[string][]model.Finding{"http://a.example.test/": nil})
	e := newEnv(t, dir, ServerOptions{})
	ok := "20260101-000000-aaaaaaaa"
	bad := []string{
		"", "?base=" + ok, "?head=" + ok,
		"?base=../../etc/passwd&head=" + ok,
		"?base=" + ok + "&head=..%2f..%2fetc",
		"?base=%2e%2e&head=" + ok,
		"?base=a/b&head=" + ok,
		"?base=a.b&head=" + ok,
		"?base=" + ok + "&head=x%00y",
		"?base=" + ok + "&head=" + strings.Repeat("z", 10) + "%20",
	}
	for _, q := range bad {
		if code, b := e.diff(q); code != 400 {
			t.Errorf("%q: %d %s, ожидался 400", q, code, b)
		}
	}
	if code, b := e.diff("?base=" + ok + "&head=20990101-000000-deadbeef"); code != 404 || !strings.Contains(string(b), "не найден") {
		t.Errorf("несуществующий запуск: %d %s", code, b)
	}
	if code, b := e.diff("?base=" + ok + "&head=20260101-000001-bbbbbbbb"); code != 404 || !strings.Contains(string(b), "нет сохранённых отчётов") {
		t.Errorf("запуск без отчётов: %d %s", code, b)
	}
	// метод POST не разрешён
	resp, _ := e.do(http.MethodPost, "/api/diff?base="+ok+"&head="+ok, nil, "")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /api/diff: %d", resp.StatusCode)
	}
}

// Точные счётчики на фикстурах: одна находка исчезла, одна появилась, одна осталась; цели added/removed/common.
func TestDiffFixtureCounts(t *testing.T) {
	dir := t.TempDir()
	const A, B = "20260101-000000-aaaaaaaa", "20260102-000000-bbbbbbbb"
	keep := fx("F-keep", "Нет HSTS", "http_security", 443, model.SeverityMedium)
	gone := fx("F-gone", "TLS 1.0", "tls_audit", 443, model.SeverityHigh)
	fresh := fx("F-new", "CVE-2099-0001: nginx", "cve_lookup", 80, model.SeverityCritical)
	sameID80 := fx("F-same", "Версия в заголовке", "http_baseline", 80, model.SeverityLow)
	sameID8080 := fx("F-same", "Версия в заголовке", "http_baseline", 8080, model.SeverityLow) // другой порт → другая находка
	downgraded := fx("F-sev", "Cookie без Secure", "http_security", 80, model.SeverityHigh)
	downgradedHead := downgraded
	downgradedHead.Severity = model.SeverityMedium
	writeFixtureRun(t, dir, A, StatusDone, true, map[string][]model.Finding{
		"http://app.example.test/":     {keep, gone, sameID80, downgraded, keep}, // дубль keep схлопывается
		"http://removed.example.test/": {fx("F-r", "Старая цель", "http_baseline", 80, model.SeverityInfo)},
	})
	writeFixtureRun(t, dir, B, StatusDone, true, map[string][]model.Finding{
		"http://app.example.test/":   {keep, fresh, sameID80, sameID8080, downgradedHead},
		"http://added.example.test/": {fx("F-a", "Новая цель", "http_baseline", 80, model.SeverityLow)},
	})
	e := newEnv(t, dir, ServerOptions{})
	code, b := e.diff("?base=" + A + "&head=" + B)
	if code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	var d DiffResult
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.AddedTargets) != 1 || d.AddedTargets[0] != "http://added.example.test/" ||
		len(d.RemovedTargets) != 1 || d.RemovedTargets[0] != "http://removed.example.test/" ||
		len(d.CommonTargets) != 1 || d.CommonTargets[0] != "http://app.example.test/" {
		t.Errorf("цели: +%v -%v =%v", d.AddedTargets, d.RemovedTargets, d.CommonTargets)
	}
	// new: fresh, sameID8080, Новая цель = 3; resolved: gone, Старая цель = 2;
	// unchanged: keep, sameID80, downgraded = 3
	if d.NewTotal != 3 || d.ResolvedTotal != 2 || d.UnchangedTotal != 3 {
		t.Errorf("счётчики: new=%d resolved=%d unchanged=%d", d.NewTotal, d.ResolvedTotal, d.UnchangedTotal)
	}
	// base: keep(M) gone(H) same80(L) downgraded(H) + removed(info); head: keep(M) fresh(C) same80(L) same8080(L) downgraded(M) + added(L)
	wantBase := map[string]int{"critical": 0, "high": 2, "medium": 1, "low": 1, "info": 1}
	wantHead := map[string]int{"critical": 1, "high": 0, "medium": 2, "low": 3, "info": 0}
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if d.BaseBySeverity[s] != wantBase[s] || d.HeadBySeverity[s] != wantHead[s] || d.DeltaBySeverity[s] != wantHead[s]-wantBase[s] {
			t.Errorf("%s: base=%d head=%d delta=%d", s, d.BaseBySeverity[s], d.HeadBySeverity[s], d.DeltaBySeverity[s])
		}
	}
	if d.NewBySeverity["critical"] != 1 || d.ResBySeverity["high"] != 1 || d.ResBySeverity["info"] != 1 {
		t.Errorf("new/resolved по критичности: %v %v", d.NewBySeverity, d.ResBySeverity)
	}
	for _, tg := range d.Targets {
		if tg.URL != "http://app.example.test/" {
			continue
		}
		if len(tg.New) != 2 || len(tg.Resolved) != 1 || tg.Resolved[0].ID != "F-gone" || len(tg.Unchanged) != 3 {
			t.Errorf("цель app: new=%d resolved=%d unchanged=%d", len(tg.New), len(tg.Resolved), len(tg.Unchanged))
		}
		for _, u := range tg.Unchanged {
			if u.ID == "F-sev" && (u.Severity != "medium" || u.BaseSeverity != "high") {
				t.Errorf("смена критичности не отражена: %+v", u)
			}
		}
	}
	// base == head: всё unchanged
	code, b = e.diff("?base=" + A + "&head=" + A)
	var same DiffResult
	_ = json.Unmarshal(b, &same)
	if code != 200 || same.NewTotal != 0 || same.ResolvedTotal != 0 || same.UnchangedTotal != 5 {
		t.Errorf("сравнение запуска с самим собой: %d new=%d res=%d unch=%d", code, same.NewTotal, same.ResolvedTotal, same.UnchangedTotal)
	}
}

// Реальный diff двух запусков через оркестратор на одном httptest-моке, чьё поведение меняется между запусками.
func TestDiffTwoRealRunsOnMock(t *testing.T) {
	var phase atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if phase.Load() == 0 {
			w.Header().Set("Server", "nginx/1.18.0") // исчезнет: CVE и раскрытие версии
		} else {
			w.Header().Set("X-Powered-By", "PHP/7.4.3") // появится
		}
		fmt.Fprint(w, "<html><body>synthetic</body></html>")
	}))
	defer mock.Close()
	e := newEnv(t, "", ServerOptions{})
	start := func() string {
		resp, b := e.postJSON(map[string]any{"urls": mock.URL + "/", "checks": []string{"http_baseline"}, "rps": 2})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("%d %s", resp.StatusCode, b)
		}
		id := decodeRun(t, b).ID
		if r := e.waitFinal(id, 60*time.Second); r.Status != StatusDone {
			t.Fatalf("статус %s", r.Status)
		}
		return id
	}
	base := start()
	phase.Store(1)
	head := start()
	code, b := e.diff("?base=" + base + "&head=" + head)
	if code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	var d DiffResult
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.CommonTargets) != 1 || len(d.AddedTargets) != 0 || len(d.RemovedTargets) != 0 {
		t.Fatalf("цели: %+v", d)
	}
	if d.NewTotal == 0 || d.ResolvedTotal == 0 || d.UnchangedTotal == 0 {
		t.Fatalf("ожидались new/resolved/unchanged > 0: %d/%d/%d", d.NewTotal, d.ResolvedTotal, d.UnchangedTotal)
	}
	tg := d.Targets[0]
	hasCVE := func(fs []DiffFinding) bool {
		for _, f := range fs {
			if len(f.CVE) > 0 && f.CVE[0] == "CVE-2021-23017" {
				return true
			}
		}
		return false
	}
	if !hasCVE(tg.Resolved) || hasCVE(tg.New) || hasCVE(tg.Unchanged) {
		t.Errorf("CVE-2021-23017 (nginx/1.18.0) должна быть resolved")
	}
	phpNew := false
	for _, f := range tg.New {
		if strings.Contains(f.Title+f.Component+f.Evidence, "PHP") {
			phpNew = true
		}
	}
	if !phpNew {
		t.Errorf("X-Powered-By: PHP/7.4.3 должна появиться как new: %+v", tg.New)
	}
	sumDelta := 0
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		sumDelta += d.DeltaBySeverity[s]
		if d.DeltaBySeverity[s] != d.HeadBySeverity[s]-d.BaseBySeverity[s] {
			t.Errorf("дельта %s", s)
		}
	}
	if sumDelta != d.NewTotal-d.ResolvedTotal {
		t.Errorf("Σдельт %d ≠ new−resolved %d", sumDelta, d.NewTotal-d.ResolvedTotal)
	}
	// запущенный (не завершённый) запуск → 409
	slow := slowTarget(t)
	resp, b2 := e.postJSON(map[string]any{"urls": slow.URL + "/", "checks": []string{"http_baseline"}, "module_timeout_sec": 30})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("%d %s", resp.StatusCode, b2)
	}
	active := decodeRun(t, b2).ID
	if code, b := e.diff("?base=" + base + "&head=" + active); code != 409 {
		t.Errorf("активный запуск: %d %s, ожидался 409", code, b)
	}
	e.do(http.MethodPost, "/api/runs/"+active+"/cancel", nil, "")
	e.waitFinal(active, 30*time.Second)
}
