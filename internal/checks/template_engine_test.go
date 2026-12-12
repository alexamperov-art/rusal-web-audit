package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"rusal-web-audit/internal/cve"
	"rusal-web-audit/internal/model"
)

// baseTpl — минимальный корректный шаблон; тесты модифицируют копию.
func baseTpl() map[string]any {
	return map[string]any{
		"id": "test-tpl", "name": "Тестовый шаблон", "severity": "low", "category": "exposure",
		"description": "d", "recommendation": "r", "severity_rationale": "s",
		"method": "GET", "paths": []any{"x/info"},
		"matchers": []any{map[string]any{"type": "word", "values": []any{"marker"}}},
	}
}

func tplJSON(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustParseTpl(t *testing.T, m map[string]any) *Template {
	t.Helper()
	ts, err := parseTemplates(tplJSON(t, m), "test.json")
	if err != nil || len(ts) != 1 {
		t.Fatalf("шаблон не загрузился: %v", err)
	}
	return ts[0]
}

func TestTemplateValidationRejects(t *testing.T) {
	cases := map[string]func(m map[string]any){
		"POST":              func(m map[string]any) { m["method"] = "POST" },
		"PUT":               func(m map[string]any) { m["method"] = "PUT" },
		"DELETE lower":      func(m map[string]any) { m["method"] = "delete" },
		"traversal":         func(m map[string]any) { m["paths"] = []any{"../etc/passwd"} },
		"dot segment":       func(m map[string]any) { m["paths"] = []any{"a/./b"} },
		"encoded traversal": func(m map[string]any) { m["paths"] = []any{"%2e%2e/x"} },
		"absolute URL":      func(m map[string]any) { m["paths"] = []any{"http://evil.example/x"} },
		"query":             func(m map[string]any) { m["paths"] = []any{"x?debug=1"} },
		"backslash":         func(m map[string]any) { m["paths"] = []any{"a\\b"} },
		"empty path":        func(m map[string]any) { m["paths"] = []any{""} },
		"no paths":          func(m map[string]any) { m["paths"] = []any{} },
		"too many paths":    func(m map[string]any) { m["paths"] = []any{"a", "b", "c", "d", "e", "f", "g", "h", "i"} },
		"bad id":            func(m map[string]any) { m["id"] = "Bad ID!" },
		"bad severity":      func(m map[string]any) { m["severity"] = "urgent" },
		"bad category":      func(m map[string]any) { m["category"] = "exploit" },
		"no description":    func(m map[string]any) { delete(m, "description") },
		"no rationale":      func(m map[string]any) { delete(m, "severity_rationale") },
		"unknown field":     func(m map[string]any) { m["matcher"] = []any{} },
		"bad regex":         func(m map[string]any) { m["matchers"] = []any{map[string]any{"type": "regex", "values": []any{"("}}} },
		"only negative": func(m map[string]any) {
			m["matchers"] = []any{map[string]any{"type": "word", "values": []any{"x"}, "negative": true}}
		},
		"only status": func(m map[string]any) {
			m["matchers"] = []any{map[string]any{"type": "status", "values": []any{"200"}}}
		},
		"bad matcher type":    func(m map[string]any) { m["matchers"] = []any{map[string]any{"type": "dsl", "values": []any{"x"}}} },
		"bad condition":       func(m map[string]any) { m["matchers_condition"] = "xor" },
		"HEAD with body part": func(m map[string]any) { m["method"] = "HEAD" },
		"extractor bad regex": func(m map[string]any) {
			m["extractors"] = []any{map[string]any{"type": "regex", "pattern": "(", "version_group": 1}}
		},
		"extractor bad group": func(m map[string]any) {
			m["extractors"] = []any{map[string]any{"type": "regex", "pattern": "v(\\d)", "version_group": 3}}
		},
		"extractor bad prodgr": func(m map[string]any) {
			m["extractors"] = []any{map[string]any{"type": "regex", "pattern": "v(\\d)", "product": "$7", "version_group": 1}}
		},
	}
	for name, mod := range cases {
		m := baseTpl()
		mod(m)
		if _, err := parseTemplates(tplJSON(t, m), "t.json"); err == nil {
			t.Errorf("%s: шаблон должен быть отклонён", name)
		}
	}
	// Корректные варианты принимаются: HEAD с заголовочным matcher, путь с ведущим «/» нормализуется.
	m := baseTpl()
	m["method"], m["paths"] = "HEAD", []any{"/x/info"}
	m["matchers"] = []any{map[string]any{"type": "header", "values": []any{"X-Marker"}}}
	tp := mustParseTpl(t, m)
	nm := baseTpl()
	delete(nm, "method")
	if d := mustParseTpl(t, nm); d.Method != http.MethodGet {
		t.Errorf("метод по умолчанию: %s (ожидали GET, как в Nuclei)", d.Method)
	}
	if tp.Paths[0] != "x/info" || tp.Method != http.MethodHead {
		t.Errorf("нормализация: %+v", tp.Paths)
	}
}

func resp(status int, hdr map[string]string, body string) *tplResponse {
	h := http.Header{}
	for k, v := range hdr {
		h.Set(k, v)
	}
	return &tplResponse{status: status, header: h, body: []byte(body), hdrText: headerText(h)}
}

func TestTemplateMatchers(t *testing.T) {
	mk := func(cond string, matchers ...map[string]any) *Template {
		m := baseTpl()
		ms := []any{}
		for _, x := range matchers {
			ms = append(ms, x)
		}
		m["matchers"] = ms
		if cond != "" {
			m["matchers_condition"] = cond
		}
		return mustParseTpl(t, m)
	}
	word := func(cond string, ci bool, v ...string) map[string]any {
		vals := []any{}
		for _, s := range v {
			vals = append(vals, s)
		}
		return map[string]any{"type": "word", "values": vals, "condition": cond, "case_insensitive": ci}
	}
	r := resp(200, map[string]string{"Content-Type": "application/json", "X-Backend": "alpha"}, `{"alpha": 1, "Beta": 2}`)
	cases := []struct {
		name string
		tpl  *Template
		want bool
	}{
		{"word or", mk("", word("or", false, "zzz", "\"alpha\"")), true},
		{"word and miss", mk("", word("and", false, "\"alpha\"", "zzz")), false},
		{"word and hit", mk("", word("and", false, "\"alpha\"", "\"Beta\"")), true},
		{"case sensitive", mk("", word("", false, "\"beta\"")), false},
		{"case insensitive", mk("", word("", true, "\"beta\"")), true},
		{"regex", mk("", map[string]any{"type": "regex", "values": []any{"^\\{\\s*\"alpha\""}}), true},
		{"regex miss", mk("", map[string]any{"type": "regex", "values": []any{"^<html"}}), false},
		{"header name", mk("", map[string]any{"type": "header", "values": []any{"X-Backend"}}), true},
		{"header name:value", mk("", map[string]any{"type": "header", "values": []any{"Content-Type: json"}}), true},
		{"header value miss", mk("", map[string]any{"type": "header", "values": []any{"Content-Type: text/html"}}), false},
		{"header absent", mk("", map[string]any{"type": "header", "values": []any{"X-Nope"}}), false},
		{"status ok", mk("", word("", false, "alpha"), map[string]any{"type": "status", "values": []any{"200"}}), true},
		{"status miss (and)", mk("", word("", false, "alpha"), map[string]any{"type": "status", "values": []any{"403"}}), false},
		{"status miss (or)", mk("or", word("", false, "alpha"), map[string]any{"type": "status", "values": []any{"403"}}), true},
		{"negative blocks", mk("", word("", false, "alpha"), map[string]any{"type": "word", "values": []any{"Beta"}, "negative": true}), false},
		{"negative passes", mk("", word("", false, "alpha"), map[string]any{"type": "word", "values": []any{"<html"}, "negative": true, "case_insensitive": true}), true},
		{"part header word", mk("", map[string]any{"type": "word", "part": "header", "values": []any{"X-Backend: alpha"}}), true},
		{"part all", mk("", map[string]any{"type": "word", "part": "all", "values": []any{"X-Backend", "\"Beta\""}, "condition": "and"}), true},
	}
	for _, c := range cases {
		if got := c.tpl.matches(r); got != c.want {
			t.Errorf("%s: matches=%v, ожидали %v", c.name, got, c.want)
		}
	}
}

func TestTemplateExtractors(t *testing.T) {
	m := baseTpl()
	m["extractors"] = []any{
		map[string]any{"type": "regex", "pattern": "Server: (Apache|nginx)/(\\d+\\.\\d+\\.\\d+)", "product": "$1", "version_group": 2},
		map[string]any{"type": "regex", "pattern": "build ([^ ]+)", "product": "Foo", "version_group": 1},
	}
	tp := mustParseTpl(t, m)
	got := tp.extract(resp(200, nil, "marker Server: nginx/1.18.0 build <script>"))
	if len(got) != 1 || got[0].product != "nginx" || got[0].version != "1.18.0" {
		t.Errorf("извлечение: %+v (мусор вместо версии должен отбрасываться)", got)
	}
}

func TestBuiltinTemplatesSane(t *testing.T) {
	ts, err := BuiltinTemplates()
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) < 10 {
		t.Fatalf("встроенных шаблонов %d", len(ts))
	}
	expo := exposurePathSet()
	uniq := map[string]bool{}
	for _, tp := range ts {
		if tp.Method != http.MethodGet && tp.Method != http.MethodHead {
			t.Errorf("%s: метод %s", tp.ID, tp.Method)
		}
		for _, p := range tp.Paths {
			if expo[strings.ToLower(p)] {
				t.Errorf("%s: путь %s уже опрашивает exposure_audit", tp.ID, p)
			}
			uniq[strings.ToLower(p)] = true
		}
	}
	if len(uniq) > 14 {
		t.Errorf("уникальных путей %d > 14 (бюджет ~7 с при 2 rps)", len(uniq))
	}
}

// tplServer — мок: считает запросы по путям и методам.
type tplServer struct {
	mu   sync.Mutex
	hits map[string]int
}

func (s *tplServer) count(r *http.Request) {
	s.mu.Lock()
	s.hits[r.Method+" "+r.URL.Path]++
	s.mu.Unlock()
}

func runTA(t *testing.T, a TemplateAudit, url string) model.CheckResult {
	t.Helper()
	return a.Run(context.Background(), mustTarget(t, url), Config{Timeout: 3 * time.Second})
}

const apacheStatus = "<html><head><title>Apache Status</title></head><body><h1>Apache Server Status for 10.0.0.1 (via 10.0.0.1)</h1><dl><dt>Server Version: Apache/2.4.49 (Unix)</dt></dl></body></html>"

func TestTemplateAuditEndToEndCVEAndDedup(t *testing.T) {
	st := &tplServer{hits: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.count(r)
		switch r.URL.Path {
		case "/server-status":
			w.Header().Set("Content-Type", "text/html; charset=ISO-8859-1")
			w.Header().Set("X-Status-Marker", "1")
			_, _ = w.Write([]byte(apacheStatus))
		case "/actuator/info":
			w.Header().Set("Content-Type", "application/vnd.spring-boot.actuator.v3+json")
			_, _ = w.Write([]byte(`{"build":{"artifact":"shop","version":"1.4.2"},"spring-boot":{"version":"2.5.0"}}`))
		case "/actuator/prometheus":
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = w.Write([]byte("# HELP go_info Information about the Go environment.\n# TYPE go_info gauge\ngo_info{version=\"go1.20.1\"} 1\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Пользовательский шаблон на тот же путь server-status (HEAD + header) — запрос не дублируется.
	dir := t.TempDir()
	m := baseTpl()
	m["id"], m["method"], m["paths"] = "user-status-header", "HEAD", []any{"server-status"}
	m["matchers"] = []any{map[string]any{"type": "header", "values": []any{"X-Status-Marker"}}}
	if err := os.WriteFile(filepath.Join(dir, "user.json"), tplJSON(t, m), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := NewTemplateAudit(dir)
	if err != nil {
		t.Fatal(err)
	}
	res := runTA(t, a, srv.URL)
	if res.Status != model.CheckOK {
		t.Fatalf("статус %s: %s %s", res.Status, res.Error, res.Limitation)
	}
	for k, n := range st.hits {
		if n != 1 {
			t.Errorf("путь %s запрошен %d раз (ожидали 1)", k, n)
		}
	}
	if st.hits["HEAD /server-status"] != 0 || st.hits["GET /server-status"] != 1 {
		t.Errorf("для общего пути должен быть один GET: %v", st.hits)
	}
	ids := map[string]*model.Finding{}
	for i := range res.Findings {
		f := &res.Findings[i]
		for _, id := range []string{"apache-server-status", "spring-boot-actuator-info", "prometheus-actuator-metrics", "user-status-header"} {
			if strings.Contains(f.Evidence, "Шаблон "+id+" ") {
				ids[id] = f
			}
		}
		if f.Module != templateAuditName || f.Evidence == "" || f.Recommendation == "" || f.CVSSv31 != nil || f.Port == 0 || !strings.HasPrefix(f.ID, "TPL-") {
			t.Errorf("находка заполнена неверно: %+v", *f)
		}
	}
	if len(ids) != 4 || len(res.Findings) != 4 {
		t.Fatalf("находки: %s", titles(res.Findings))
	}
	if ids["apache-server-status"].Severity != model.SeverityMedium {
		t.Errorf("server-status: %s", ids["apache-server-status"].Severity)
	}
	if strings.Contains(ids["user-status-header"].Evidence, "embedded:") {
		t.Errorf("источник пользовательского шаблона: %s", ids["user-status-header"].Evidence)
	}
	comp := map[string]model.ComponentInfo{}
	for _, c := range res.Components {
		comp[c.Product] = c
		if c.Kind != model.ComponentFromTemplate || !strings.HasPrefix(c.Basis, "template ") {
			t.Errorf("компонент: %+v", c)
		}
	}
	if c := comp["Apache HTTP Server"]; c.Version != "2.4.49" || c.Basis != "template apache-server-status: server-status" {
		t.Errorf("Apache: %+v", c)
	}
	if comp["Spring Boot"].Version != "2.5.0" || comp["Go"].Version != "1.20.1" {
		t.Errorf("компоненты: %+v", res.Components)
	}
	// Связка с cve_lookup: Apache 2.4.49 из шаблона -> CVE-2021-41773 (оффлайн-каталог).
	rep := model.TargetReport{Target: mustTarget(t, srv.URL), Components: res.Components}
	cr := cve.Analyze(context.Background(), rep, cve.Options{Enabled: true})
	found := false
	for _, f := range cr.Findings {
		for _, id := range f.CVE {
			if id == "CVE-2021-41773" {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("cve_lookup не нашёл CVE-2021-41773 по компоненту из шаблона: %d находок, %v", len(cr.Findings), cr.Limitations)
	}
}

// Обязательный негативный тест: SPA отдаёт 200 OK index.html на любой путь — 0 находок.
func TestTemplateAuditSPAFallbackNoFindings(t *testing.T) {
	spa := "<!DOCTYPE html><html><head><title>Shop</title><script src=\"/app.js\"></script></head><body><div id=\"root\"></div><!-- \"version\": \"1.2.3\" Apache Server Status for Server Version: Apache/2.4.49 --></body></html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(spa))
	}))
	defer srv.Close()
	res := runTA(t, TemplateAudit{}, srv.URL)
	if len(res.Findings) != 0 || len(res.Components) != 0 {
		t.Errorf("SPA-fallback дал ложные находки: %s %+v", titles(res.Findings), res.Components)
	}
	if res.Status == model.CheckError {
		t.Errorf("статус %s: %s", res.Status, res.Error)
	}

	// JSON catch-all (одно и то же на любой путь, с эхом пути) — тоже 0 находок.
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"path":"` + r.URL.Path + `","version":"1.2.3","openapi":"3.0.1","paths":{},"propertySources":[],"activeProfiles":[],"name":"x","dependencies":{}}`))
	}))
	defer api.Close()
	res = runTA(t, TemplateAudit{}, api.URL)
	if len(res.Findings) != 0 {
		t.Errorf("JSON catch-all дал ложные находки: %s", titles(res.Findings))
	}

	// 200 с HTML на конкретном JSON-пути (страница-заглушка) — негативные matchers отсекают.
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/actuator/env" || r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("<html><body>{\"propertySources\":[],\"activeProfiles\":[],\"version\":\"1.0\"}</body></html>"))
			return
		}
		http.NotFound(w, r)
	}))
	defer stub.Close()
	res = runTA(t, TemplateAudit{}, stub.URL)
	if len(res.Findings) != 0 {
		t.Errorf("HTML под видом JSON дал находки: %s", titles(res.Findings))
	}
}

func TestTemplateAuditStatusAndScope(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/actuator/env") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403) // без matcher статуса не-2xx не засчитывается
			_, _ = w.Write([]byte(`{"propertySources":[],"activeProfiles":[]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	res := runTA(t, TemplateAudit{}, srv.URL+"/app/")
	if len(res.Findings) != 0 {
		t.Errorf("403 засчитан: %s", titles(res.Findings))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) == 0 {
		t.Fatal("запросов не было")
	}
	for _, p := range paths {
		if !strings.HasPrefix(p, "/app/") {
			t.Errorf("запрос вне префикса цели: %s", p)
		}
	}
	if !strings.Contains(res.Limitation, "префикса") {
		t.Errorf("ограничение о префиксе не записано: %s", res.Limitation)
	}
}

func TestTemplateAuditCancelled(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := TemplateAudit{}.Run(ctx, mustTarget(t, srv.URL), Config{Timeout: time.Second})
	if res.Status != model.CheckError || len(res.Findings) != 0 {
		t.Errorf("отменённый контекст: %s", res.Status)
	}
}

func TestLoadTemplatesDirErrors(t *testing.T) {
	write := func(dir, name string, m map[string]any) {
		if err := os.WriteFile(filepath.Join(dir, name), tplJSON(t, m), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ok := t.TempDir()
	write(ok, "a.json", baseTpl())
	if err := os.WriteFile(filepath.Join(ok, "notes.txt"), []byte("не шаблон"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := NewTemplateAudit(ok)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewTemplateAudit("")
	if len(a.Templates()) != len(b.Templates())+1 {
		t.Errorf("пользовательский шаблон не добавлен: %d vs %d", len(a.Templates()), len(b.Templates()))
	}
	bad := t.TempDir()
	m := baseTpl()
	m["method"] = "POST"
	write(bad, "bad.json", m)
	if _, err := NewTemplateAudit(bad); err == nil || !strings.Contains(err.Error(), "bad.json") {
		t.Errorf("POST-шаблон должен отклоняться с именем файла: %v", err)
	}
	dup := t.TempDir()
	m = baseTpl()
	m["id"] = "apache-server-status"
	write(dup, "dup.json", m)
	if _, err := NewTemplateAudit(dup); err == nil {
		t.Error("дубликат id встроенного шаблона должен отклоняться")
	}
	if _, err := NewTemplateAudit(filepath.Join(ok, "nope")); err == nil {
		t.Error("несуществующий каталог должен давать ошибку")
	}
	arr := t.TempDir()
	m1, m2 := baseTpl(), baseTpl()
	m2["id"] = "test-tpl-2"
	bs, _ := json.Marshal([]any{m1, m2})
	if err := os.WriteFile(filepath.Join(arr, "multi.json"), bs, 0o600); err != nil {
		t.Fatal(err)
	}
	if ts, err := LoadTemplatesDir(arr); err != nil || len(ts) != 2 {
		t.Errorf("массив шаблонов: %d %v", len(ts), err)
	}
}

func TestRegistryReplaceTemplateAudit(t *testing.T) {
	r := DefaultRegistry()
	n := len(r.Names())
	a, _ := NewTemplateAudit("")
	r.Replace(a)
	if len(r.Names()) != n {
		t.Errorf("Replace изменил число модулей: %d -> %d", n, len(r.Names()))
	}
	found := false
	for _, x := range r.Names() {
		if x == templateAuditName {
			found = true
		}
	}
	if !found {
		t.Error("template_audit не зарегистрирован")
	}
}
