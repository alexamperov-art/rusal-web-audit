package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strconv"
	"strings"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/ratelimit"
)

func runHS(t *testing.T, rawURL string) model.CheckResult {
	t.Helper()
	return HTTPSecurity{}.Run(context.Background(), mustTarget(t, rawURL), Config{Timeout: 3 * time.Second})
}

func hsFinding(t *testing.T, res model.CheckResult, sub string, st model.FindingStatus, sev model.Severity) *model.Finding {
	t.Helper()
	f := findTitle(res, sub)
	if f == nil {
		t.Fatalf("нет находки %q; есть: %s", sub, titles(res.Findings))
	}
	if f.Status != st || f.Severity != sev || f.CVSSv31 != nil || f.Module != "http_security" || f.Port == 0 || f.Evidence == "" || f.Recommendation == "" || f.SeverityRationale == "" {
		t.Errorf("находка %q заполнена неверно: %+v", sub, *f)
	}
	return f
}

func htmlHandler(extra func(w http.ResponseWriter, r *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if extra != nil {
			extra(w, r)
		}
		w.WriteHeader(200)
	})
}

func TestHTTPSecurityHTMLMissingHeaders(t *testing.T) {
	srv := httptest.NewServer(htmlHandler(nil))
	defer srv.Close()
	res := runHS(t, srv.URL)
	hsFinding(t, res, "Отсутствует заголовок Content-Security-Policy", model.StatusConfirmed, model.SeverityLow)
	hsFinding(t, res, "Отсутствует заголовок Referrer-Policy", model.StatusConfirmed, model.SeverityInfo)
	hsFinding(t, res, "Отсутствует заголовок Permissions-Policy", model.StatusConfirmed, model.SeverityInfo)
	for _, dup := range []string{"X-Content-Type-Options", "X-Frame-Options", "Strict-Transport-Security"} {
		if findTitle(res, dup) != nil {
			t.Errorf("дубль проверки http_baseline: %s", dup)
		}
	}
	if len(res.Findings) != 3 || res.Status != model.CheckOK {
		t.Errorf("findings=%s status=%s lim=%q", titles(res.Findings), res.Status, res.Limitation)
	}
	if f := res.Findings[0]; f.Port != portOf(t, srv) {
		t.Errorf("Port=%d", f.Port)
	}
}

func TestHTTPSecurityJSONAPINoFalseFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("{\"ok\":true}"))
	}))
	defer srv.Close()
	res := runHS(t, srv.URL)
	if len(res.Findings) != 0 || res.Status != model.CheckOK {
		t.Errorf("JSON API получил ложные находки: %s (status=%s)", titles(res.Findings), res.Status)
	}
}

func TestHTTPSecurityCSPAndReferrerVariants(t *testing.T) {
	cases := []struct {
		name, csp, rp string
		wantWeak      bool
		wantUnsafeURL bool
	}{
		{"weak", "default-src 'self' 'unsafe-inline' 'unsafe-eval'", "no-referrer", true, false},
		{"weak script-src", "script-src 'unsafe-inline' 'unsafe-eval' https:", "no-referrer", true, false},
		{"nonce neutralizes inline", "script-src 'nonce-abc' 'unsafe-inline'", "no-referrer", false, false},
		{"hash neutralizes inline", "script-src 'self' 'sha256-abc=' 'unsafe-inline'", "no-referrer", false, false},
		{"eval not neutralized by nonce", "script-src 'nonce-abc' 'unsafe-eval'", "no-referrer", true, false},
		{"only inline", "script-src 'self' 'unsafe-inline'", "no-referrer", true, false},
		{"wildcard script-src", "script-src *", "no-referrer", true, false},
		{"https: scheme wildcard", "default-src 'self' https:", "no-referrer", true, false},
		{"strict-dynamic neutralizes wildcard", "script-src 'nonce-a' 'strict-dynamic' https: 'unsafe-inline'", "no-referrer", false, false},
		{"wildcard only in img-src", "default-src 'self'; img-src *", "no-referrer", false, false},
		{"strict", "default-src 'self'", "no-referrer", false, false},
		{"unsafe-url", "default-src 'self'", "unsafe-url", false, true},
	}
	for _, c := range cases {
		srv := httptest.NewServer(htmlHandler(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Security-Policy", c.csp)
			w.Header().Set("Referrer-Policy", c.rp)
			w.Header().Set("Permissions-Policy", "camera=()")
		}))
		res := runHS(t, srv.URL)
		srv.Close()
		if (findTitle(res, "Ослабленная политика") != nil) != c.wantWeak {
			t.Errorf("%s: weak=%v, находки: %s", c.name, c.wantWeak, titles(res.Findings))
		}
		if (findTitle(res, "unsafe-url") != nil) != c.wantUnsafeURL {
			t.Errorf("%s: unsafe-url=%v, находки: %s", c.name, c.wantUnsafeURL, titles(res.Findings))
		}
		if findTitle(res, "Отсутствует") != nil {
			t.Errorf("%s: ложное «Отсутствует»: %s", c.name, titles(res.Findings))
		}
	}
}

func TestHTTPSecurityWeakHSTS(t *testing.T) {
	for _, tc := range []struct {
		hsts string
		want bool
	}{{"max-age=60", true}, {"max-age=15552000", false}, {"max-age=31536000; includeSubDomains", false}, {"", false}} {
		srv := httptest.NewTLSServer(htmlHandler(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Permissions-Policy", "camera=()")
			if tc.hsts != "" {
				w.Header().Set("Strict-Transport-Security", tc.hsts)
			}
		}))
		res := runHS(t, srv.URL)
		srv.Close()
		got := findTitle(res, "Слабый заголовок Strict-Transport-Security") != nil
		if got != tc.want {
			t.Errorf("HSTS %q: weak=%v, находки: %s", tc.hsts, got, titles(res.Findings))
		}
		if tc.want {
			f := findTitle(res, "Слабый заголовок")
			if f.Severity != model.SeverityLow || f.Status != model.StatusConfirmed || !strings.Contains(f.Evidence, "max-age=60") {
				t.Errorf("HSTS: %+v", *f)
			}
		}
		// самоподписанный сертификат httptest: повтор с InsecureSkipVerify, partial; сертификат — зона tls_audit
		if res.Status != model.CheckPartial || !strings.Contains(res.Limitation, "tls_audit") {
			t.Errorf("TLS fallback: status=%s lim=%q", res.Status, res.Limitation)
		}
	}
}

func TestHTTPSecurityCookiesRedactedAndGraded(t *testing.T) {
	srv := httptest.NewTLSServer(htmlHandler(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "sessionid=SUPERSECRET123; Path=/")
		w.Header().Add("Set-Cookie", "theme=dark; Path=/; HttpOnly; Secure; SameSite=Lax")
		w.Header().Add("Set-Cookie", "pref=1; Path=/")
		w.Header().Add("Set-Cookie", "cross=ZZSECRET; Path=/; HttpOnly; SameSite=None")
		w.Header().Add("Set-Cookie", "gone=; Max-Age=0; Path=/")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=()")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}))
	defer srv.Close()
	res := runHS(t, srv.URL)
	for _, f := range res.Findings {
		if strings.Contains(f.Evidence, "SUPERSECRET123") || strings.Contains(f.Evidence, "ZZSECRET") {
			t.Errorf("значение cookie попало в отчёт: %s", f.Evidence)
		}
	}
	count := func(comp, sub string) *model.Finding {
		for i := range res.Findings {
			if res.Findings[i].Component == comp && strings.Contains(res.Findings[i].Title, sub) {
				return &res.Findings[i]
			}
		}
		return nil
	}
	f := count("Cookie sessionid", "HttpOnly")
	if f == nil || f.Severity != model.SeverityMedium || !strings.Contains(f.Evidence, "sessionid=<redacted>; Path=/") {
		t.Errorf("sessionid HttpOnly: %+v", f)
	}
	if f := count("Cookie sessionid", "Secure"); f == nil || f.Severity != model.SeverityMedium {
		t.Errorf("sessionid Secure: %+v", f)
	}
	if f := count("Cookie sessionid", "SameSite"); f == nil || f.Severity != model.SeverityLow {
		t.Errorf("sessionid SameSite: %+v", f)
	}
	if f := count("Cookie pref", "HttpOnly"); f == nil || f.Severity != model.SeverityLow {
		t.Errorf("несессионная cookie должна получать low: %+v", f)
	}
	if f := count("Cookie cross", "SameSite=None"); f == nil || f.Severity != model.SeverityMedium {
		t.Errorf("SameSite=None без Secure: %+v", f)
	}
	for _, c := range res.Findings {
		if c.Component == "Cookie theme" || c.Component == "Cookie gone" {
			t.Errorf("ложная находка для корректной/удаляемой cookie: %+v", c)
		}
	}
}

func TestHTTPSecurityCookieSecureNotRequiredOnHTTP(t *testing.T) {
	srv := httptest.NewServer(htmlHandler(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "theme=dark; Path=/; HttpOnly; SameSite=Lax")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=()")
	}))
	defer srv.Close()
	if res := runHS(t, srv.URL); len(res.Findings) != 0 {
		t.Errorf("Secure на HTTP не требуется: %s", titles(res.Findings))
	}
}

func corsHandler(setup func(origin string, h http.Header)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if o := r.Header.Get("Origin"); o != "" {
			setup(o, w.Header())
		}
		w.WriteHeader(200)
	})
}

func TestHTTPSecurityCORS(t *testing.T) {
	cases := []struct {
		name  string
		setup func(string, http.Header)
		title string
		st    model.FindingStatus
		sev   model.Severity
	}{
		{"reflect+credentials", func(o string, h http.Header) {
			h.Set("Access-Control-Allow-Origin", o)
			h.Set("Access-Control-Allow-Credentials", "true")
		}, "тестовый сторонний Origin вместе с Access-Control-Allow-Credentials: true", model.StatusConfirmed, model.SeverityHigh},
		{"star+credentials", func(o string, h http.Header) {
			h.Set("Access-Control-Allow-Origin", "*")
			h.Set("Access-Control-Allow-Credentials", "true")
		}, "Access-Control-Allow-Origin: * вместе с Allow-Credentials", model.StatusConfirmed, model.SeverityMedium},
		{"reflect only", func(o string, h http.Header) { h.Set("Access-Control-Allow-Origin", o) },
			"тестовый сторонний Origin (без credentials)", model.StatusPotential, model.SeverityLow},
	}
	for _, c := range cases {
		srv := httptest.NewServer(corsHandler(c.setup))
		res := runHS(t, srv.URL)
		srv.Close()
		f := hsFinding(t, res, c.title, c.st, c.sev)
		if !strings.Contains(f.Evidence, "https://audit-cors-check.invalid") || f.Component != "CORS" {
			t.Errorf("%s: %+v", c.name, *f)
		}
	}
	// безобидные варианты — без находок
	for name, setup := range map[string]func(string, http.Header){
		"star only": func(o string, h http.Header) { h.Set("Access-Control-Allow-Origin", "*") },
		"fixed": func(o string, h http.Header) {
			h.Set("Access-Control-Allow-Origin", "https://app.example.com")
			h.Set("Access-Control-Allow-Credentials", "true")
		},
		"none": func(o string, h http.Header) {},
	} {
		srv := httptest.NewServer(corsHandler(setup))
		res := runHS(t, srv.URL)
		srv.Close()
		if len(res.Findings) != 0 {
			t.Errorf("%s: ложная CORS-находка: %s", name, titles(res.Findings))
		}
	}
}

func methodsHandler(allow string, trace func(w http.ResponseWriter, r *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodOptions:
			if allow != "" {
				w.Header().Set("Allow", allow)
			}
			w.WriteHeader(200)
		case "TRACE":
			trace(w, r)
		default:
			w.WriteHeader(200)
		}
	})
}

func TestHTTPSecurityOptionsAndTrace(t *testing.T) {
	echo := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "message/http")
		w.WriteHeader(200)
		b, _ := httputil.DumpRequest(r, false)
		_, _ = w.Write(b)
	}
	notAllowed := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusMethodNotAllowed) }
	okNoEcho := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200); _, _ = w.Write([]byte("hello")) }

	srv := httptest.NewServer(methodsHandler("GET, HEAD, PUT, DELETE, TRACE", echo))
	res := runHS(t, srv.URL)
	srv.Close()
	f := hsFinding(t, res, "потенциально небезопасные HTTP-методы", model.StatusPotential, model.SeverityLow)
	if !strings.Contains(f.Description, "PUT") || !strings.Contains(f.Description, "DELETE") || !strings.Contains(f.Description, "не отправлялись") {
		t.Errorf("описание: %s", f.Description)
	}
	hsFinding(t, res, "TRACE", model.StatusConfirmed, model.SeverityMedium)

	// TRACE заявлен в Allow, но реально отвечает 405 — находки по TRACE нет; PUT в Allow — potential
	srv2 := httptest.NewServer(methodsHandler("GET, TRACE, PUT", notAllowed))
	res = runHS(t, srv2.URL)
	srv2.Close()
	if findTitle(res, "TRACE") != nil {
		t.Errorf("ложная находка TRACE при ответе 405: %s", titles(res.Findings))
	}
	hsFinding(t, res, "потенциально небезопасные", model.StatusPotential, model.SeverityLow)

	// 200 без отражения маркера — не находка
	srv3 := httptest.NewServer(methodsHandler("GET, HEAD, OPTIONS", okNoEcho))
	res = runHS(t, srv3.URL)
	srv3.Close()
	if len(res.Findings) != 0 {
		t.Errorf("ложные находки: %s", titles(res.Findings))
	}
}

func TestHTTPSecurityErrorStatusesNoFindings(t *testing.T) {
	for _, code := range []int{404, 500} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Add("Set-Cookie", "sessionid=abc; Path=/")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.WriteHeader(code)
		}))
		res := runHS(t, srv.URL)
		srv.Close()
		if len(res.Findings) != 0 || res.Status != model.CheckPartial || !strings.Contains(res.Limitation, "Ответ HTTP") {
			t.Errorf("HTTP %d: findings=%s status=%s lim=%q", code, titles(res.Findings), res.Status, res.Limitation)
		}
	}
}

func TestHTTPSecurityFinalPortAfterRedirect(t *testing.T) {
	second := httptest.NewServer(htmlHandler(nil))
	defer second.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL+"/", http.StatusFound)
	}))
	defer first.Close()
	p2 := portOf(t, second)
	tg := customTarget(t, first.URL, strconv.Itoa(p2))
	res := HTTPSecurity{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second})
	if len(res.Findings) == 0 {
		t.Fatal("нет находок")
	}
	for _, f := range res.Findings {
		if f.Port != p2 {
			t.Errorf("Port=%d, ожидали порт итогового URL %d", f.Port, p2)
		}
	}
	// без разрешения порта редирект блокируется (scope)
	res = HTTPSecurity{}.Run(context.Background(), customTarget(t, first.URL, ""), Config{Timeout: 3 * time.Second})
	if res.Status != model.CheckPartial || !strings.Contains(res.Limitation, "вне scope") || len(res.Findings) != 0 {
		t.Errorf("scope: status=%s lim=%q findings=%s", res.Status, res.Limitation, titles(res.Findings))
	}
}

func TestHTTPSecurityRespectsRateLimiter(t *testing.T) {
	srv := httptest.NewServer(corsHandler(func(string, http.Header) {}))
	defer srv.Close()
	start := time.Now()
	// 4 запроса (GET, GET+Origin, OPTIONS, TRACE) при 20 rps => не быстрее ~150 мс
	_ = HTTPSecurity{}.Run(context.Background(), mustTarget(t, srv.URL), Config{Timeout: 3 * time.Second, Limiter: ratelimit.New(20)})
	if d := time.Since(start); d < 130*time.Millisecond {
		t.Errorf("запросы не ждут лимитер: %v", d)
	}
}

func TestParseSetCookieAndSessionNames(t *testing.T) {
	c, ok := parseSetCookie("ASP.NET_SessionId=abc; path=/; HttpOnly; samesite=Strict")
	if !ok || !c.httpOnly || c.secure || c.sameSite != "strict" || c.redacted != "ASP.NET_SessionId=<redacted>; path=/; HttpOnly; samesite=Strict" {
		t.Errorf("%+v", c)
	}
	if _, ok := parseSetCookie("x=; Max-Age=0"); ok {
		t.Error("удаляющая cookie должна пропускаться")
	}
	for _, n := range []string{"sessionid", "PHPSESSID", "sid", "connect.sid", "auth_token", "jwt", "csrftoken", ".AspNetCore.Cookies"} {
		if !sessionLikeName(n) {
			t.Errorf("%q должна считаться сессионной", n)
		}
	}
	for _, n := range []string{"theme", "lang", "inside", "pref"} {
		if sessionLikeName(n) {
			t.Errorf("%q не должна считаться сессионной", n)
		}
	}
}
