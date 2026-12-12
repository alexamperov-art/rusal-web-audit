package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/scope"
)

func titles(fs []model.Finding) string {
	var s []string
	for _, f := range fs {
		s = append(s, f.Title)
	}
	return strings.Join(s, " | ")
}

func mustTarget(t *testing.T, raw string) model.Target {
	t.Helper()
	tg, err := scope.ParseTarget(raw, model.PortFilter{Mode: model.PortModeURLOnly})
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestHTTPBaselineFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0 (Ubuntu)")
		w.Header().Set("X-Powered-By", "ASP.NET")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html></html>"))
	}))
	defer srv.Close()

	res := HTTPBaseline{}.Run(context.Background(), mustTarget(t, srv.URL), Config{Timeout: 3 * time.Second})
	if res.Status != model.CheckOK {
		t.Fatalf("статус %s: %s %s", res.Status, res.Error, res.Limitation)
	}
	all := titles(res.Findings)
	for _, want := range []string{"Раскрытие версии ПО в заголовке Server", "Заголовок X-Powered-By раскрывает", "Раскрытие версии ПО в заголовке X-AspNet-Version", "X-Content-Type-Options", "X-Frame-Options"} {
		if !strings.Contains(all, want) {
			t.Errorf("нет находки %q; есть: %s", want, all)
		}
	}
	if strings.Contains(all, "Strict-Transport-Security") {
		t.Error("HSTS не должен требоваться для http")
	}
	for _, f := range res.Findings {
		if f.CVSSv31 != nil || f.SeverityRationale == "" || f.Evidence == "" || f.Recommendation == "" || f.ID == "" {
			t.Errorf("некорректная находка: %+v", f)
		}
		if f.Title == "Раскрытие версии ПО в заголовке Server" && (f.Component != "nginx" || f.Version != "1.18.0") {
			t.Errorf("не разобрана версия: %s %s", f.Component, f.Version)
		}
	}
	if len(res.Services) != 1 || res.Services[0].Version != "nginx/1.18.0" {
		t.Errorf("службы: %+v", res.Services)
	}
}

func TestHTTPBaselineHardenedNoFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		w.Header().Set("Content-Type", "text/html")
	}))
	defer srv.Close()
	res := HTTPBaseline{}.Run(context.Background(), mustTarget(t, srv.URL), Config{Timeout: 3 * time.Second})
	if len(res.Findings) != 0 {
		t.Errorf("ложные срабатывания: %s", titles(res.Findings))
	}
}

func TestHTTPBaselineHSTSOnlyForHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
	}))
	defer srv.Close()
	res := HTTPBaseline{}.Run(context.Background(), mustTarget(t, srv.URL), Config{Timeout: 3 * time.Second})
	if res.Status != model.CheckPartial {
		t.Errorf("самоподписанный сертификат должен давать partial, получили %s (%s)", res.Status, res.Error)
	}
	if !strings.Contains(titles(res.Findings), "Strict-Transport-Security") {
		t.Errorf("ожидали находку HSTS: %s", titles(res.Findings))
	}
}

func TestHTTPBaselineBlocksForeignRedirect(t *testing.T) {
	var foreignHit bool
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { foreignHit = true }))
	defer foreign.Close()
	// Другое имя хоста: localhost vs 127.0.0.1
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(foreign.URL, "127.0.0.1", "localhost", 1), http.StatusFound)
	}))
	defer target.Close()
	res := HTTPBaseline{}.Run(context.Background(), mustTarget(t, target.URL), Config{Timeout: 3 * time.Second})
	if foreignHit {
		t.Fatal("редирект на сторонний хост был выполнен")
	}
	if res.Status != model.CheckPartial || !strings.Contains(res.Limitation, "вне scope") {
		t.Errorf("статус=%s lim=%q", res.Status, res.Limitation)
	}
}

func TestHTTPBaselineUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	res := HTTPBaseline{}.Run(context.Background(), mustTarget(t, u), Config{Timeout: 2 * time.Second})
	if res.Status != model.CheckError || res.Error == "" {
		t.Errorf("ожидали error, получили %+v", res)
	}
}

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	r.MustRegister(HTTPBaseline{})
	if err := r.Register(HTTPBaseline{}); err == nil {
		t.Error("ожидали ошибку дубликата")
	}
	if _, ok := r.Get("http_baseline"); !ok {
		t.Error("модуль не найден")
	}
	if len(DefaultRegistry().Names()) == 0 {
		t.Error("пустой DefaultRegistry")
	}
}
