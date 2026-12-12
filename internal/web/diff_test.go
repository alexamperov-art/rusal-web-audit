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
	writeFixtureRunWith(t, dir, id, status, withSummary, targets, nil)
}

// fixtureHealth задаёт, какие модули и с каким статусом отработали у цели (nil — все модули находок «ok»), и статус цели.
type fixtureHealth struct {
	TargetStatus string            // "" -> ok
	Modules      map[string]string // модуль -> статус; пропуск модуля = не запускался
	NoReport     bool              // не писать <slug>.json
	Ports        []int             // AllowedPorts (nil -> 80, 443, 8080)
}

func writeFixtureRunWith(t *testing.T, dir, id string, status string, withSummary bool, targets map[string][]model.Finding, health map[string]fixtureHealth) {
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
		h, hasH := health[url]
		tg.AllowedPorts = []int{80, 443, 8080}
		if h.Ports != nil {
			tg.AllowedPorts = h.Ports
		}
		tst := "ok"
		if h.TargetStatus != "" {
			tst = h.TargetStatus
		}
		mods := h.Modules
		if !hasH || mods == nil {
			mods = map[string]string{}
			for _, f := range fs {
				mods[f.Module] = "ok"
			}
		}
		var crs []model.CheckResult
		for m, st := range mods {
			crs = append(crs, model.CheckResult{Module: m, Status: st})
		}
		tr := model.TargetReport{Target: tg, Status: tst, Findings: fs, CheckResults: crs}
		b, _ := json.Marshal(tr)
		if !h.NoReport {
			if err := os.WriteFile(filepath.Join(rd, slug+".json"), b, 0o644); err != nil {
				t.Fatal(err)
			}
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
	writeFixtureRunWith(t, dir, B, StatusDone, true, map[string][]model.Finding{
		"http://app.example.test/":   {keep, fresh, sameID80, sameID8080, downgradedHead},
		"http://added.example.test/": {fx("F-a", "Новая цель", "http_baseline", 80, model.SeverityLow)},
	}, map[string]fixtureHealth{"http://app.example.test/": {Modules: map[string]string{
		"http_security": "ok", "cve_lookup": "ok", "http_baseline": "ok", "tls_audit": "ok"}}})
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
	// new: fresh, sameID8080, Новая цель = 3; resolved: gone = 1; unverified: «Старая цель» (цели нет в head) = 1;
	// changed: downgraded = 1; unchanged: keep, sameID80 = 2
	if d.NewTotal != 3 || d.ResolvedTotal != 1 || d.UnverifiedTotal != 1 || d.ChangedTotal != 1 || d.UnchangedTotal != 2 {
		t.Errorf("счётчики: new=%d resolved=%d unverified=%d changed=%d unchanged=%d", d.NewTotal, d.ResolvedTotal, d.UnverifiedTotal, d.ChangedTotal, d.UnchangedTotal)
	}
	// base: keep(M) gone(H) same80(L) downgraded(H) + removed(info); head: keep(M) fresh(C) same80(L) same8080(L) downgraded(M) + added(L)
	wantBase := map[string]int{"critical": 0, "high": 2, "medium": 1, "low": 1, "info": 1}
	wantHead := map[string]int{"critical": 1, "high": 0, "medium": 2, "low": 3, "info": 0}
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if d.BaseBySeverity[s] != wantBase[s] || d.HeadBySeverity[s] != wantHead[s] || d.DeltaBySeverity[s] != wantHead[s]-wantBase[s] {
			t.Errorf("%s: base=%d head=%d delta=%d", s, d.BaseBySeverity[s], d.HeadBySeverity[s], d.DeltaBySeverity[s])
		}
	}
	if d.NewBySeverity["critical"] != 1 || d.ResBySeverity["high"] != 1 || d.ResBySeverity["info"] != 0 || d.UnverBySeverity["info"] != 1 {
		t.Errorf("new/resolved по критичности: %v %v", d.NewBySeverity, d.ResBySeverity)
	}
	for _, tg := range d.Targets {
		if tg.URL != "http://app.example.test/" {
			continue
		}
		if len(tg.New) != 2 || len(tg.Resolved) != 1 || tg.Resolved[0].ID != "F-gone" || len(tg.Unchanged) != 2 || len(tg.Changed) != 1 {
			t.Errorf("цель app: new=%d resolved=%d unchanged=%d changed=%d", len(tg.New), len(tg.Resolved), len(tg.Unchanged), len(tg.Changed))
		}
		for _, u := range tg.Changed {
			if u.ID == "F-sev" && (u.Severity != "medium" || u.BaseSeverity != "high") {
				t.Errorf("смена критичности не отражена: %+v", u)
			}
		}
	}
	// base == head: всё unchanged
	code, b = e.diff("?base=" + A + "&head=" + A)
	var same DiffResult
	_ = json.Unmarshal(b, &same)
	if code != 200 || same.NewTotal != 0 || same.ResolvedTotal != 0 || same.UnchangedTotal != 5 || same.UnverifiedTotal != 0 || same.ChangedTotal != 0 {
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

// BUG-04: «исправлено» только при доказательстве; иначе — «не перепроверено» с причиной.
func TestDiffUnverifiedWhenHeadCannotProveFix(t *testing.T) {
	dir := t.TempDir()
	const A, B = "20260103-000000-aaaaaaaa", "20260103-000001-bbbbbbbb"
	mk := func(id, mod string, port int) model.Finding { return fx(id, "t-"+id, mod, port, model.SeverityHigh) }
	base := map[string][]model.Finding{
		"http://ok.example.test/":       {mk("OK", "tls_audit", 443)},
		"http://failed.example.test/":   {mk("FAIL", "tls_audit", 443)},
		"http://noreport.example.test/": {mk("NOREP", "tls_audit", 443)},
		"http://partial.example.test/":  {mk("PART", "tls_audit", 443)},
		"http://notrun.example.test/":   {mk("NOTRUN", "tls_audit", 443)},
		"http://port.example.test/":     {mk("PORT", "tls_audit", 8443)},
		"http://cve.example.test/":      {mk("CVE", "cve_lookup", 80)},
	}
	head := map[string][]model.Finding{
		"http://ok.example.test/": nil, "http://failed.example.test/": nil, "http://noreport.example.test/": nil,
		"http://partial.example.test/": nil, "http://notrun.example.test/": nil, "http://port.example.test/": nil, "http://cve.example.test/": nil,
	}
	health := map[string]fixtureHealth{
		"http://ok.example.test/":       {Modules: map[string]string{"tls_audit": "ok"}},
		"http://failed.example.test/":   {TargetStatus: "failed", Modules: map[string]string{"tls_audit": "error"}},
		"http://noreport.example.test/": {NoReport: true},
		"http://partial.example.test/":  {TargetStatus: "partial", Modules: map[string]string{"tls_audit": "partial"}},
		"http://notrun.example.test/":   {Modules: map[string]string{"http_baseline": "ok"}},
		"http://port.example.test/":     {Modules: map[string]string{"tls_audit": "ok"}},
		"http://cve.example.test/":      {TargetStatus: "partial", Modules: map[string]string{"cve_lookup": "ok", "tls_audit": "error"}},
	}
	writeFixtureRun(t, dir, A, StatusDone, true, base)
	writeFixtureRunWith(t, dir, B, StatusDone, true, head, health)
	e := newEnv(t, dir, ServerOptions{})
	code, b := e.diff("?base=" + A + "&head=" + B)
	if code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	var d DiffResult
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	if d.ResolvedTotal != 1 || d.UnverifiedTotal != 6 {
		t.Fatalf("resolved=%d unverified=%d (ожидали 1 и 6)", d.ResolvedTotal, d.UnverifiedTotal)
	}
	for _, tg := range d.Targets {
		switch tg.URL {
		case "http://ok.example.test/":
			if len(tg.Resolved) != 1 {
				t.Errorf("ok: исправление должно быть доказано")
			}
		default:
			if len(tg.Resolved) != 0 || len(tg.Unverified) != 1 || tg.Unverified[0].Reason == "" {
				t.Errorf("%s: resolved=%d unverified=%+v", tg.URL, len(tg.Resolved), tg.Unverified)
			}
		}
	}
}

// BUG-09: ключ не зависит от заголовка/версии/критичности — их смена даёт «changed», а не пару «исправлено + новое».
func TestDiffStableKeyAcrossTitleVersionSeverity(t *testing.T) {
	dir := t.TempDir()
	const A, B = "20260104-000000-aaaaaaaa", "20260104-000001-bbbbbbbb"
	f1 := fx("CVE-GRP-nginx", "nginx 1.18.0: 3 CVE", "cve_lookup", 80, model.SeverityHigh)
	f1.Version = "1.18.0"
	f2 := f1
	f2.Title = "nginx 1.18.0: 4 CVE"
	f2.Severity = model.SeverityCritical
	u := "http://stable.example.test/"
	writeFixtureRun(t, dir, A, StatusDone, true, map[string][]model.Finding{u: {f1}})
	writeFixtureRun(t, dir, B, StatusDone, true, map[string][]model.Finding{u: {f2}})
	e := newEnv(t, dir, ServerOptions{})
	code, b := e.diff("?base=" + A + "&head=" + B)
	var d DiffResult
	_ = json.Unmarshal(b, &d)
	if code != 200 || d.NewTotal != 0 || d.ResolvedTotal != 0 || d.UnverifiedTotal != 0 || d.ChangedTotal != 1 {
		t.Fatalf("ожидали одну changed: %d new=%d res=%d unv=%d chg=%d", code, d.NewTotal, d.ResolvedTotal, d.UnverifiedTotal, d.ChangedTotal)
	}
	c := d.Targets[0].Changed[0]
	if c.BaseSeverity != "high" || c.Severity != "critical" || c.BaseTitle != f1.Title {
		t.Errorf("changed: %+v", c)
	}
}
