package checks

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"rusal-web-audit/internal/model"
)

const (
	tMixedActive = "Mixed Content"
	tMixedForm   = "Форма на HTTPS-странице отправляется по HTTP"
	tPrivIP      = "Раскрытие внутреннего IP-адреса"
	tDebugTok    = "отладочный профилировщик"
	tPwCache     = "Страница с формой пароля кэшируется"
)

func pageServer(tls bool, hdr map[string]string, body string, n *int64) *httptest.Server {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n != nil {
			atomic.AddInt64(n, 1)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		for k, v := range hdr {
			w.Header().Add(k, v)
		}
		_, _ = w.Write([]byte(body))
	})
	if tls {
		return httptest.NewTLSServer(h)
	}
	return httptest.NewServer(h)
}

func zapRun(t *testing.T, tls bool, hdr map[string]string, body string) model.CheckResult {
	t.Helper()
	srv := pageServer(tls, hdr, body, nil)
	defer srv.Close()
	return runHS(t, srv.URL)
}

func TestZAPMixedContent(t *testing.T) {
	page := `<html><head>
<link rel="stylesheet" href="http://cdn.example.com/a.css">
<script src="HTTP://cdn.example.com/a.js"></script>
</head><body><iframe src="http://w.example.com/"></iframe>
<form action="http://search.example.com/q"><input name="q"></form>
</body></html>`
	res := zapRun(t, true, nil, page)
	f := hsFinding(t, res, tMixedActive, model.StatusConfirmed, model.SeverityMedium)
	for _, want := range []string{"a.css", "a.js", "w.example.com"} {
		if !strings.Contains(f.Evidence, want) {
			t.Errorf("evidence без %s: %s", want, f.Evidence)
		}
	}
	hsFinding(t, res, tMixedForm, model.StatusConfirmed, model.SeverityLow)

	// Негатив: те же ресурсы в комментарии / noscript / template, https и относительные URL, ссылки <a>,
	// форма с паролем (её учитывает auth_audit), rel=icon по http.
	neg := `<html><head>
<!-- <script src="http://cdn.example.com/old.js"></script> -->
<noscript><link rel="stylesheet" href="http://cdn.example.com/ns.css"></noscript>
<template><script src="http://cdn.example.com/t.js"></script></template>
<script src="https://cdn.example.com/a.js"></script><script src="/local.js"></script>
<link rel="icon" href="http://cdn.example.com/favicon.ico">
</head><body><a href="http://example.com/">ссылка</a>
<form action="http://login.example.com/" method="post"><input type="password" name="p"></form>
<script>var u = "<script src='http://x.example.com/inline.js'>";</script>
</body></html>`
	res = zapRun(t, true, map[string]string{"Cache-Control": "no-store"}, neg)
	for _, bad := range []string{tMixedActive, tMixedForm} {
		if findTitle(res, bad) != nil {
			t.Errorf("ложное срабатывание %q: %s", bad, findTitle(res, bad).Evidence)
		}
	}
	// По HTTP смешанного содержимого не бывает.
	res = zapRun(t, false, nil, page)
	if findTitle(res, tMixedActive) != nil || findTitle(res, tMixedForm) != nil {
		t.Errorf("Mixed Content на HTTP-странице: %s", titles(res.Findings))
	}
}

func TestZAPMixedContentCommentOnly(t *testing.T) {
	res := zapRun(t, true, nil, "<html><body><!-- <script src=\"http://cdn.example.com/a.js\"></script> --></body></html>")
	if findTitle(res, tMixedActive) != nil {
		t.Error("script src=http:// внутри комментария не должен давать Mixed Content")
	}
}

func TestZAPPrivateIPHeaders(t *testing.T) {
	res := zapRun(t, false, map[string]string{
		"X-Backend-Server": "app-node-3 (10.20.30.40:8080)",
		"Via":              "1.1 192.168.1.5 (squid/5.7)",
	}, "<html></html>")
	f := hsFinding(t, res, tPrivIP, model.StatusConfirmed, model.SeverityLow)
	if !strings.Contains(f.Evidence, "10.20.30.40") || !strings.Contains(f.Evidence, "192.168.1.5") {
		t.Errorf("evidence: %s", f.Evidence)
	}
	for name, hdr := range map[string]map[string]string{
		"public":     {"X-Backend-Server": "8.8.8.8"},
		"loopback":   {"X-Upstream": "127.0.0.1:9000"},
		"invalid":    {"X-Real-Server": "10.0.0.256"},
		"version":    {"Via": "1.1 varnish (Varnish/6.0.10.1)"},
		"172.32":     {"X-Upstream": "172.32.0.1"},
		"other hdr":  {"X-Other-Info": "10.0.0.1"},
		"in-version": {"Content-Location": "/index.html.10.0.0.1x"},
	} {
		res := zapRun(t, false, hdr, "<html></html>")
		if g := findTitle(res, tPrivIP); g != nil {
			t.Errorf("%s: ложное срабатывание: %s", name, g.Evidence)
		}
	}
	// Работает и для не-HTML ответа (JSON API).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Upstream", "172.16.5.9:8080")
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	if findTitle(runHS(t, srv.URL), tPrivIP) == nil {
		t.Error("частный IP в JSON-ответе не найден")
	}
}

func TestZAPDebugToken(t *testing.T) {
	res := zapRun(t, false, map[string]string{"X-Debug-Token": "a1b2c3", "X-Debug-Token-Link": "/_profiler/a1b2c3"}, "<html></html>")
	f := hsFinding(t, res, tDebugTok, model.StatusConfirmed, model.SeverityMedium)
	if !strings.Contains(f.Evidence, "/_profiler/a1b2c3") {
		t.Errorf("evidence: %s", f.Evidence)
	}
	res = zapRun(t, false, map[string]string{"X-Symfony-Cache": "GET /: miss", "X-Request-Id": "abc"}, "<html></html>")
	if findTitle(res, tDebugTok) != nil {
		t.Error("X-Symfony-Cache без X-Debug-Token не означает профилировщик")
	}
}

func TestZAPPasswordPageCache(t *testing.T) {
	login := "<html><body><form method=\"post\" action=\"/login\"><input name=\"u\"><input type=\"password\" name=\"p\"></form></body></html>"
	res := zapRun(t, false, map[string]string{"Cache-Control": "private, max-age=600"}, login)
	f := hsFinding(t, res, tPwCache, model.StatusConfirmed, model.SeverityLow)
	if !strings.Contains(f.Evidence, "max-age=600") {
		t.Errorf("evidence: %s", f.Evidence)
	}
	hsFinding(t, zapRun(t, false, nil, login), tPwCache, model.StatusConfirmed, model.SeverityLow)
	for name, c := range map[string]struct {
		hdr  map[string]string
		body string
	}{
		"no-store":        {map[string]string{"Cache-Control": "no-cache, no-store, must-revalidate"}, login},
		"commented form":  {nil, "<html><body><!-- " + login + " --></body></html>"},
		"no password":     {nil, "<html><body><form><input name=\"q\"></form></body></html>"},
		"text 'password'": {nil, "<html><body><p>Забыли password?</p></body></html>"},
	} {
		if g := findTitle(zapRun(t, false, c.hdr, c.body), tPwCache); g != nil {
			t.Errorf("%s: ложное срабатывание: %s", name, g.Evidence)
		}
	}
}

// Правила ZAP работают по уже полученному ответу: число запросов к цели не меняется.
func TestZAPNoExtraRequests(t *testing.T) {
	var plain, rich int64
	s1 := pageServer(true, nil, "<html><body>ok</body></html>", &plain)
	defer s1.Close()
	runHS(t, s1.URL)
	s2 := pageServer(true, map[string]string{"X-Debug-Token": "x", "Via": "1.1 10.1.1.1"},
		"<html><body><script src=\"http://cdn.example.com/a.js\"></script><form><input type=password></form></body></html>", &rich)
	defer s2.Close()
	res := runHS(t, s2.URL)
	if plain != rich {
		t.Errorf("запросов: без находок %d, с находками %d", plain, rich)
	}
	n := 0
	for _, f := range res.Findings {
		if f.Component == "Passive rules (ZAP-style)" {
			n++
			if f.Module != "http_security" || !strings.HasPrefix(f.ID, "HS-") || f.CVSSv31 != nil {
				t.Errorf("находка: %+v", f)
			}
		}
	}
	if n != 4 {
		t.Errorf("ожидали 4 ZAP-находки, есть: %s", titles(res.Findings))
	}
}

func TestDebugSignatureStackTraces(t *testing.T) {
	pos := map[string]string{
		"Go panic (stack trace)": "panic: runtime error: invalid memory address or nil pointer dereference\n[signal SIGSEGV]\n\ngoroutine 42 [running]:\nmain.handler(...)\n",
		"Java stack trace":       "<pre>\njava.lang.NullPointerException: boom\n\tat com.acme.shop.Cart.total(Cart.java:42)\n\tat com.acme.shop.Api.get(Api.java:17)\n</pre>",
		"PHP Fatal error":        "<br />\n<b>Fatal error</b>:  Uncaught Error: Call to undefined function foo() in /var/www/html/index.php:12",
	}
	for want, body := range pos {
		if got := debugSignature([]byte(body)); got != want {
			t.Errorf("%s: получили %q", want, got)
		}
	}
	if got := debugSignature([]byte("PHP Fatal error:  Allowed memory size exhausted in /srv/app/lib.php on line 77")); got != "PHP Fatal error" {
		t.Errorf("PHP on line: %q", got)
	}
	neg := []string{
		"Don't panic: our support is 24/7",
		"panic: something\n(no goroutine dump)",
		"Ошибка: java.lang.NullPointerException — обратитесь в поддержку",
		"java.lang.IllegalStateException: x\n\tat com.acme.A.b(A.java:1)\n",
		"<p>A Fatal error: occurred, please retry later</p>",
		"<code>goroutine 1 [running]:</code> пример из документации",
	}
	for _, b := range neg {
		if got := debugSignature([]byte(b)); got != "" {
			t.Errorf("ложное срабатывание %q на %q", got, b)
		}
	}
}

func TestZAPPassiveMixedContent(t *testing.T) {
	const tPassive = "пассивный Mixed Content"
	page := `<html><body>
<img src="http://img.example.com/a.png"><img src="HTTP://img.example.com/a.png">
<video src="http://media.example.com/v.mp4"><source src="http://media.example.com/v.webm"></video>
<audio src="http://media.example.com/a.mp3"></audio>
</body></html>`
	res := zapRun(t, true, nil, page)
	f := hsFinding(t, res, tPassive, model.StatusConfirmed, model.SeverityLow)
	for _, want := range []string{"img.example.com/a.png", "<video", "<source", "<audio"} {
		if !strings.Contains(f.Evidence, want) {
			t.Errorf("evidence без %s: %s", want, f.Evidence)
		}
	}
	if n := strings.Count(f.Evidence, "<img"); n != 2 {
		t.Errorf("ожидалось 2 записи <img> (регистр схемы различается), получено %d: %s", n, f.Evidence)
	}
	if findTitle(res, "загружает активное содержимое") != nil {
		t.Errorf("пассивное содержимое не должно давать активный Mixed Content: %s", titles(res.Findings))
	}

	neg := `<html><head>
<!-- <img src="http://img.example.com/old.png"> -->
<noscript><img src="http://img.example.com/ns.png"></noscript>
<template><img src="http://img.example.com/t.png"></template>
<style>.a{background:url(http://img.example.com/s.png)}</style>
<textarea><img src="http://img.example.com/ta.png"></textarea>
</head><body><img src="https://img.example.com/ok.png"><img src="/local.png"><a href="http://example.com/"><img src="data:image/gif;base64,R0lGOD"></a>
<script>var s = "<img src='http://img.example.com/js.png'>";</script>
</body></html>`
	res = zapRun(t, true, nil, neg)
	if f := findTitle(res, tPassive); f != nil {
		t.Errorf("ложное срабатывание: %s", f.Evidence)
	}
	res = zapRun(t, false, nil, page)
	if findTitle(res, tPassive) != nil {
		t.Errorf("пассивный Mixed Content на HTTP-странице: %s", titles(res.Findings))
	}
}
