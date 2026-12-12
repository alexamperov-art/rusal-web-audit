package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/report"
)

func runExp(t *testing.T, rawURL string) model.CheckResult {
	t.Helper()
	return ExposureAudit{}.Run(context.Background(), mustTarget(t, rawURL), Config{Timeout: 3 * time.Second})
}

// routes: путь -> (Content-Type, тело); остальное — 404 (или fallback).
func expServer(t *testing.T, routes map[string][2]string, fallback http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rt, ok := routes[r.URL.Path]; ok {
			w.Header().Set("Content-Type", rt[0])
			_, _ = w.Write([]byte(rt[1]))
			return
		}
		if fallback != nil {
			fallback(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func expFinding(t *testing.T, res model.CheckResult, sub string, sev model.Severity) *model.Finding {
	t.Helper()
	f := findTitle(res, sub)
	if f == nil {
		t.Fatalf("нет находки %q; есть: %s (lim=%q)", sub, titles(res.Findings), res.Limitation)
	}
	if f.Status != model.StatusConfirmed || f.Severity != sev || f.CVSSv31 != nil || f.Port == 0 || f.Module != "exposure_audit" {
		t.Errorf("находка %q: %+v", sub, *f)
	}
	return f
}

func assertNoLeak(t *testing.T, res model.CheckResult, target string, secrets ...string) {
	t.Helper()
	tr := model.TargetReport{Target: mustTarget(t, target), Findings: res.Findings, CheckResults: []model.CheckResult{res}, Limitations: []string{res.Limitation}, SummaryCounts: map[model.Severity]int{}}
	js, _ := json.Marshal(tr)
	md := report.TargetMarkdown(tr)
	for _, s := range secrets {
		if strings.Contains(string(js), s) || strings.Contains(md, s) || strings.Contains(res.Limitation, s) {
			t.Errorf("секрет %q попал в отчёт", s)
		}
	}
}

func TestExposureSPASoft404NoFalsePositives(t *testing.T) {
	shell := "<!doctype html><html><head><title>App</title></head><body><div id=\"root\">App</div><script src=\"/static/js/main.js\"></script></body></html>"
	srv := expServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(shell))
	})
	res := runExp(t, srv.URL)
	if len(res.Findings) != 0 {
		t.Errorf("ложные находки на SPA soft-404: %s", titles(res.Findings))
	}
	// SPA, вставляющая запрошенный путь в страницу, тоже не даёт находок
	srv2 := expServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!doctype html><div id=\"root\" data-path=\"" + r.URL.Path + "\">App</div>"))
	})
	if res := runExp(t, srv2.URL); len(res.Findings) != 0 {
		t.Errorf("ложные находки на SPA с путём в теле: %s", titles(res.Findings))
	}
	// soft-404 «200 text/plain» для любого пути: .env-подобного содержимого нет — находок нет
	srv3 := expServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	})
	if res := runExp(t, srv3.URL); len(res.Findings) != 0 {
		t.Errorf("ложные находки: %s", titles(res.Findings))
	}
}

func TestExposureEnvKeysOnly(t *testing.T) {
	env := "# config\nAPP_ENV=production\nDB_HOST=10.0.0.5\nDB_PASSWORD=SuperSecretP@ss\nexport API_KEY=sk_live_XYZ987\nnot a pair\n"
	srv := expServer(t, map[string][2]string{"/.env": {"text/plain", env}}, nil)
	res := runExp(t, srv.URL)
	f := expFinding(t, res, "Открытый файл .env", model.SeverityHigh)
	if !strings.Contains(f.Evidence, "Ключи (4): APP_ENV, DB_HOST, DB_PASSWORD, API_KEY") {
		t.Errorf("Evidence: %s", f.Evidence)
	}
	assertNoLeak(t, res, srv.URL, "SuperSecretP@ss", "sk_live_XYZ987", "10.0.0.5", "production")
	// HTML-страница с KEY=VALUE — не находка
	srv2 := expServer(t, map[string][2]string{"/.env": {"text/html", "<html>A_B=1\nC_D=2</html>"}}, nil)
	if res := runExp(t, srv2.URL); len(res.Findings) != 0 {
		t.Errorf("HTML принят за .env: %s", titles(res.Findings))
	}
	// одна пара — недостаточно
	srv3 := expServer(t, map[string][2]string{"/.env": {"text/plain", "ONLY_ONE=1\n"}}, nil)
	if res := runExp(t, srv3.URL); len(res.Findings) != 0 {
		t.Errorf("одна строка KEY=VALUE принята за .env: %s", titles(res.Findings))
	}
}

func TestExposureAppsettingsKeysOnly(t *testing.T) {
	js := "{\"ConnectionStrings\":{\"Default\":\"Server=db;User Id=sa;Password=Pa55w0rd!\"},\"Logging\":{\"LogLevel\":{\"Default\":\"Information\"}},\"AllowedHosts\":\"*\"}"
	srv := expServer(t, map[string][2]string{"/appsettings.json": {"application/json", js}}, nil)
	res := runExp(t, srv.URL)
	f := expFinding(t, res, "appsettings", model.SeverityHigh)
	if !strings.Contains(f.Evidence, "AllowedHosts, ConnectionStrings, Logging") {
		t.Errorf("Evidence: %s", f.Evidence)
	}
	assertNoLeak(t, res, srv.URL, "Pa55w0rd", "User Id=sa", "Server=db", "Information")

	srv2 := expServer(t, map[string][2]string{"/appsettings.Development.json": {"application/json", "{\"Logging\":{\"LogLevel\":{}}}"}}, nil)
	expFinding(t, runExp(t, srv2.URL), "appsettings", model.SeverityMedium)

	srv3 := expServer(t, map[string][2]string{"/appsettings.json": {"application/json", "{\"name\":\"x\"}"}}, nil)
	if res := runExp(t, srv3.URL); len(res.Findings) != 0 {
		t.Errorf("JSON без характерных ключей принят за appsettings: %s", titles(res.Findings))
	}
}

func TestExposureOtherSignatures(t *testing.T) {
	srv := expServer(t, map[string][2]string{
		"/.git/HEAD":          {"text/plain", "ref: refs/heads/main\n"},
		"/openapi.json":       {"application/json", "{\"openapi\":\"3.0.1\",\"info\":{\"title\":\"api\"},\"paths\":{\"/a\":{},\"/b\":{}}}"},
		"/nginx_status":       {"text/plain", "Active connections: 2 \nserver accepts handled requests\n 10 10 20 \nReading: 0 Writing: 1 Waiting: 1 \n"},
		"/metrics":            {"text/plain; version=0.0.4", "# HELP http_requests_total Total.\n# TYPE http_requests_total counter\nhttp_requests_total 5\n"},
		"/web.config":         {"application/xml", "<?xml version=\"1.0\"?><configuration><connectionStrings><add name=\"db\" connectionString=\"Password=WebCfgSecret\"/></connectionStrings><system.webServer></system.webServer></configuration>"},
		"/swagger/index.html": {"text/html", "<html><div id=\"swagger-ui\"></div><script>SwaggerUIBundle({})</script></html>"},
	}, nil)
	res := runExp(t, srv.URL)
	f := expFinding(t, res, "Открытый репозиторий Git", model.SeverityHigh)
	if !strings.Contains(f.Evidence, "ref: refs/heads/main") {
		t.Errorf("Evidence: %s", f.Evidence)
	}
	f = expFinding(t, res, "OpenAPI/Swagger", model.SeverityLow)
	if !strings.Contains(f.Evidence, "OpenAPI 3.0.1, путей (paths): 2") {
		t.Errorf("Evidence: %s", f.Evidence)
	}
	expFinding(t, res, "nginx", model.SeverityLow)
	expFinding(t, res, "Prometheus", model.SeverityLow)
	f = expFinding(t, res, "web.config", model.SeverityHigh)
	if !strings.Contains(f.Evidence, "<connectionStrings>") || !strings.Contains(f.Evidence, "<system.webServer>") || strings.Contains(f.Evidence, "<system.web>,") {
		t.Errorf("Evidence: %s", f.Evidence)
	}
	expFinding(t, res, "Swagger UI / ReDoc", model.SeverityInfo)
	assertNoLeak(t, res, srv.URL, "WebCfgSecret", "http_requests_total 5")
}

func TestExposureDocsMarkerInSoft404Ignored(t *testing.T) {
	page := "<!doctype html><div id=\"swagger-ui\"></div><script>SwaggerUIBundle()</script>"
	srv := expServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(page + r.URL.Path))
	})
	if res := runExp(t, srv.URL); len(res.Findings) != 0 {
		t.Errorf("маркер есть в soft-404 — находки быть не должно: %s", titles(res.Findings))
	}
}

func TestExposureRedirectNeverFinding(t *testing.T) {
	srv := expServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("APP_ENV=x\nDB_HOST=y\n"))
	})
	if res := runExp(t, srv.URL); len(res.Findings) != 0 {
		t.Errorf("3xx не может быть находкой: %s", titles(res.Findings))
	}
}

func TestExposureSubdirectoryScope(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := expServer(t, map[string][2]string{"/team-03/app1/.env": {"text/plain", "A_KEY=1\nB_KEY=2\n"}, "/.env": {"text/plain", "ROOT_KEY=1\nROOT_TWO=2\n"}}, nil)
	inner := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		inner.ServeHTTP(w, r)
	})
	res := runExp(t, srv.URL+"/team-03/app1?x=1")
	if len(paths) < 10 {
		t.Fatalf("слишком мало запросов: %v", paths)
	}
	for _, p := range paths {
		if p != "/team-03/app1" && !strings.HasPrefix(p, "/team-03/app1/") {
			t.Errorf("запрос вне префикса цели: %s", p)
		}
	}
	if !strings.Contains(res.Limitation, "Служебные пути проверялись строго внутри префикса URL цели; корневые пути хоста вне префикса не опрашивались") {
		t.Errorf("Limitation: %q", res.Limitation)
	}
	f := expFinding(t, res, ".env", model.SeverityHigh)
	if !strings.Contains(f.Evidence, "/team-03/app1/.env") || strings.Contains(f.Evidence, "ROOT_KEY") {
		t.Errorf("Evidence: %s", f.Evidence)
	}
}

func TestExposureDebugPages(t *testing.T) {
	asp := expServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(500)
		_, _ = w.Write([]byte("<html><h1>An unhandled exception occurred while processing the request.</h1><pre>System.Exception at Startup.cs line 42 ConnectionString=AspSecret123</pre></html>"))
	})
	res := runExp(t, asp.URL)
	f := expFinding(t, res, "Раскрытие отладочной информации", model.SeverityMedium)
	if !strings.Contains(f.Evidence, "ASP.NET Core Developer Exception Page") || !strings.Contains(f.Evidence, "HTTP 500") {
		t.Errorf("Evidence: %s", f.Evidence)
	}
	assertNoLeak(t, res, asp.URL, "AspSecret123", "Startup.cs")

	py := expServer(t, map[string][2]string{"/": {"text/html", "<html>ok</html>"}}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(404)
		_, _ = w.Write([]byte("Traceback (most recent call last):\n  File \"/app/views.py\", line 7\nKeyError: 'SECRET_KEY=py-secret-1'"))
	})
	res = runExp(t, py.URL)
	f = expFinding(t, res, "Раскрытие отладочной информации", model.SeverityMedium)
	if !strings.Contains(f.Evidence, "Python Traceback") || !strings.Contains(f.Evidence, "HTTP 404") {
		t.Errorf("Evidence: %s", f.Evidence)
	}
	assertNoLeak(t, res, py.URL, "py-secret-1", "views.py")

	// обычная страница ошибки без сигнатур — не находка
	plain := expServer(t, nil, nil)
	if res := runExp(t, plain.URL); len(res.Findings) != 0 {
		t.Errorf("ложные находки: %s", titles(res.Findings))
	}
}

func TestDebugSignatures(t *testing.T) {
	cases := map[string]string{
		"You&#x27;re seeing this error because you have DEBUG = True":                                     "Django DEBUG = True",
		"<title>Werkzeug Debugger</title>":                                                                "Werkzeug Debugger (Flask)",
		"Detailed Error Information: Module IIS Web Core Notification BeginRequest Error Code 0x80070005": "IIS Detailed Errors",
		"DeveloperExceptionPageMiddleware":                                                                "ASP.NET Core Developer Exception Page",
		"Detailed Error Information only":                                                                 "",
		"traceback mentioned in docs":                                                                     "",
	}
	for in, want := range cases {
		if got := debugSignature([]byte(in)); got != want {
			t.Errorf("%q: %q, ожидали %q", in, got, want)
		}
	}
}
