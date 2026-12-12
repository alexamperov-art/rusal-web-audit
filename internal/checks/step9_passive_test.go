package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"rusal-web-audit/internal/cve"
	"rusal-web-audit/internal/model"
)

// Шаг 9: пассивное извлечение версий из уже полученного ответа. Только синтетические данные и httptest.

func detKeys(ds []detected) map[string]detected {
	m := map[string]detected{}
	for _, d := range ds {
		m[d.Product+" "+d.Version] = d
	}
	return m
}

func TestStep9_HeaderComponents(t *testing.T) {
	h := http.Header{}
	h.Add("Via", "1.1 squid/5.7")
	h.Add("Via", "1.1 varnish, HTTP/1.1 edge-proxy")
	h.Set("X-Generator", "WordPress 6.4.2")
	h.Set("X-Powered-CMS", "Drupal 10 (https://www.drupal.org)")
	h.Set("X-Jenkins", "2.401.1")
	h.Set("X-Grafana-Version", "v10.2.3")
	got := detKeys(headerComponents(h))
	for k, basis := range map[string]string{
		"Squid 5.7":       "HTTP header Via: 1.1 squid/5.7",
		"WordPress 6.4.2": "HTTP header X-Generator: WordPress 6.4.2",
		"Jenkins 2.401.1": "HTTP header X-Jenkins: 2.401.1",
		"Grafana 10.2.3":  "HTTP header X-Grafana-Version: v10.2.3",
	} {
		d, ok := got[k]
		if !ok {
			t.Errorf("не найден %q: %v", k, got)
			continue
		}
		if d.Basis != basis || d.Kind != model.ComponentFromHeader {
			t.Errorf("%s: basis=%q kind=%q", k, d.Basis, d.Kind)
		}
	}
	if len(got) != 4 {
		t.Errorf("лишние компоненты (varnish без версии, HTTP/1.1, Drupal без X.Y не должны давать версию): %v", got)
	}
	// негативы
	h = http.Header{}
	h.Set("X-Jenkins", "unknown")
	h.Set("X-Grafana-Version", "10")
	h.Set("X-Generator", "Joomla! - Open Source Content Management")
	h.Set("Via", "1.1 cache-node-1734001234 (cdn/2.0)")
	if ds := headerComponents(h); len(ds) != 0 {
		t.Errorf("ожидалось отсутствие компонентов: %+v", ds)
	}
}

func TestStep9_AssetVersions(t *testing.T) {
	pos := map[string]string{
		"/static/js/jquery-3.4.1.min.js":                                                 "jQuery 3.4.1",
		"https://code.jquery.com/jquery-3.4.1.slim.min.js":                               "jQuery 3.4.1",
		"https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js":              "jQuery 3.4.1",
		"https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/css/bootstrap.min.css":        "Bootstrap 4.3.1",
		"https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/4.3.1/js/bootstrap.js": "Bootstrap 4.3.1",
		"/wp-includes/js/jquery/jquery.min.js?ver=3.4.1":                                 "jQuery 3.4.1",
		"/vendor/lodash-4.17.15.min.js":                                                  "Lodash 4.17.15",
		"https://unpkg.com/react-dom@18.2.0/umd/react-dom.production.min.js":             "React 18.2.0",
		"https://unpkg.com/swagger-ui-dist@5.9.0/swagger-ui-bundle.js":                   "Swagger UI 5.9.0",
	}
	for src, want := range pos {
		lib, ver, _, ok := assetVersion(src)
		if !ok || lib+" "+ver != want {
			t.Errorf("%s: получено %q %q %v, ожидалось %q", src, lib, ver, ok, want)
		}
	}
	for _, src := range []string{
		"/static/js/jquery.min.js?v=1734001234",      // метка времени
		"/assets/app.a1b2c3.js",                      // хэш сборки
		"/assets/app.4.3.1.js",                       // не библиотека из белого списка
		"/wp-content/themes/x/main.js?ver=6.4.2",     // чужой файл с версией сайта
		"/vendor/jquery/3.4.1/plugins/foo.js",        // файл не самой библиотеки
		"/js/jquery-ui-1.12.1.min.js",                // jquery-ui — другая библиотека
		"/css/bootstrap.min.css?v=4.3",               // не X.Y.Z
		"/js/jquery-migrate.min.js?ver=3.4.1",        // плагин, не jQuery
		"/js/jquery.min.js?ver=3.4.1.1734001234",     // не строгий semver
		"/npm/bootstrap@4.3.1/dist/js/popper.min.js", // файл не самой библиотеки
		"/images/jquery-3.4.1.png",                   // не js/css
	} {
		if lib, ver, _, ok := assetVersion(src); ok {
			t.Errorf("%s: ложная версия %s %s", src, lib, ver)
		}
	}
}

func TestStep9_HTMLComponents(t *testing.T) {
	body := []byte(`<!doctype html><html><head>
<meta name="generator" content="WordPress 6.4.2">
<META CONTENT='MediaWiki 1.39.5' NAME='Generator'>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/css/bootstrap.min.css?token=SECRET123">
<script src="/static/js/jquery-3.4.1.min.js"><\/script>
<script src="/static/js/jquery.min.js?v=1734001234"><\/script>
<script src="/assets/app.a1b2c3.js"><\/script>
<script src="/assets/main.js?ver=6.4.2"><\/script>
<meta name="generator" content="Joomla! - Open Source Content Management">
<metadata name="generator" content="Hugo 0.120.4">
</head><body></body></html>`)
	got := detKeys(htmlComponents(body))
	want := map[string]string{
		"WordPress 6.4.2":  `HTML <meta name="generator">: WordPress 6.4.2`,
		"MediaWiki 1.39.5": `HTML <meta name="generator">: MediaWiki 1.39.5`,
		"jQuery 3.4.1":     "HTML <script src>: /static/js/jquery-3.4.1.min.js (версия: имя файла)",
		"Bootstrap 4.3.1":  "HTML <link href>: cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/css/bootstrap.min.css (версия: сегмент пути bootstrap@4.3.1)",
	}
	for k, b := range want {
		if d, ok := got[k]; !ok || d.Basis != b {
			t.Errorf("%s: %+v (ожидался basis %q)", k, d, b)
		}
	}
	if len(got) != len(want) {
		t.Errorf("лишние компоненты: %v", got)
	}
	for _, d := range got {
		if strings.Contains(d.Basis, "SECRET123") {
			t.Errorf("в basis попала строка запроса: %s", d.Basis)
		}
	}
}

func TestStep9_ErrorPageFooter(t *testing.T) {
	nginx404 := []byte("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>")
	ds := errorPageComponents(404, nginx404)
	if len(ds) != 1 || ds[0].Product != "nginx" || ds[0].Version != "1.18.0" || ds[0].Basis != "HTTP error body footer (HTTP 404): nginx/1.18.0" {
		t.Fatalf("nginx 404: %+v", ds)
	}
	if ds := errorPageComponents(200, nginx404); len(ds) != 0 {
		t.Errorf("для HTTP 200 подпись не разбирается: %+v", ds)
	}
	cases := map[string]string{
		"<hr>\n<address>Apache/2.4.52 (Ubuntu) Server at app.example.test Port 80</address>": "Apache HTTP Server 2.4.52",
		"<h3>Apache Tomcat/9.0.65</h3>": "Apache Tomcat 9.0.65",
		"<hr><a href=\"https://eclipse.org/jetty\">Powered by Jetty:// 9.4.48.v20220622</a>": "Jetty 9.4.48",
	}
	for body, want := range cases {
		ds := errorPageComponents(500, []byte(body))
		if len(ds) != 1 || ds[0].Product+" "+ds[0].Version != want {
			t.Errorf("%q: %+v, ожидалось %s", body, ds, want)
		}
	}
	for _, body := range []string{"<center>nginx</center>", "<address>Apache Server at x Port 80</address>", "Apache Tomcat/9.0.0-M1"} {
		if ds := errorPageComponents(404, []byte(body)); len(ds) != 0 {
			t.Errorf("%q: ложная версия %+v", body, ds)
		}
	}
}

// Сквозная проверка: http_baseline кладёт компоненты в CheckResult.Components, cve_lookup сопоставляет их с каталогом;
// для клиентских библиотек нет находок «Раскрытие версии ПО в заголовке Server».
func TestStep9_BaselineComponentsReachCVELookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("X-Jenkins", "2.441")
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<html><head><script src="/static/jquery-3.4.1.min.js"><\/script></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.18.0</center></body></html>`))
	}))
	defer srv.Close()
	tg := mustTarget(t, srv.URL)
	res := HTTPBaseline{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second})
	comps := map[string]model.ComponentInfo{}
	for _, c := range res.Components {
		comps[c.Product+" "+c.Version] = c
		if c.Port != tg.TargetPort {
			t.Errorf("%s: порт %d", c.Product, c.Port)
		}
	}
	for _, k := range []string{"Jenkins 2.441", "jQuery 3.4.1", "nginx 1.18.0"} {
		if _, ok := comps[k]; !ok {
			t.Errorf("нет компонента %s: %v", k, comps)
		}
	}
	var jenkinsDisclosure bool
	for _, f := range res.Findings {
		if f.Title == "Раскрытие версии ПО в заголовке X-Jenkins" && f.Component == "Jenkins" && f.Version == "2.441" {
			jenkinsDisclosure = true
		}
		if strings.Contains(strings.ToLower(f.Component), "jquery") {
			t.Errorf("клиентская библиотека не должна давать находку раскрытия: %s", f.Title)
		}
		if f.Title == "Раскрытие версии ПО в заголовке Server" {
			t.Errorf("Server без версии не должен давать находку о версии: %+v", f)
		}
	}
	if !jenkinsDisclosure {
		t.Errorf("нет находки о раскрытии версии в X-Jenkins: %s", titles(res.Findings))
	}
	rep := model.TargetReport{Target: tg, Services: res.Services, Components: res.Components, Findings: res.Findings}
	cr := cve.Analyze(context.Background(), rep, cve.Options{Enabled: true})
	ids := map[string]model.Finding{}
	for _, f := range cr.Findings {
		ids[f.CVE[0]] = f
	}
	for _, id := range []string{"CVE-2024-23897", "CVE-2020-11022", "CVE-2020-11023", "CVE-2021-23017"} {
		if _, ok := ids[id]; !ok {
			t.Errorf("cve_lookup не нашёл %s по пассивному компоненту: %v", id, ids)
		}
	}
	if _, bad := ids["CVE-2019-11358"]; bad {
		t.Error("CVE-2019-11358 исправлена в jQuery 3.4.0 — 3.4.1 не затронута")
	}
	if f := ids["CVE-2020-11022"]; !strings.Contains(f.Evidence, "HTML <script src>") {
		t.Errorf("в Evidence нет основания из HTML: %s", f.Evidence)
	}
}
