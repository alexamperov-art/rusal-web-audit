package web

import (
	"regexp"
	"strings"
	"testing"
)

// Проверки встроенного фронтенда: офлайн, без небезопасных API построения DOM, корректная разметка.
func TestStaticAssetsHygiene(t *testing.T) {
	read := func(n string) string {
		b, err := staticFS.ReadFile("static/" + n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	html, js, css := read("index.html"), read("app.js"), read("app.css")
	if strings.Contains(html, "<\\/") || strings.Contains(js, "<\\/script") {
		t.Error("в index.html/app.js есть экранированный закрывающий тег <\\/…>")
	}
	if strings.Count(html, "<script") != strings.Count(html, "</"+"script>") || strings.Count(html, "<script") != 1 {
		t.Errorf("index.html: <script>=%d, </script>=%d", strings.Count(html, "<script"), strings.Count(html, "</"+"script>"))
	}
	if !strings.HasSuffix(strings.TrimSpace(html), "</html>") || strings.Count(html, "<section") != strings.Count(html, "</section>") ||
		strings.Count(html, "<div") != strings.Count(html, "</div>") {
		t.Error("index.html: нарушен баланс тегов")
	}
	if regexp.MustCompile(`\sstyle\s*=`).MatchString(html) || regexp.MustCompile(`\son[a-z]+\s*=`).MatchString(html) {
		t.Error("index.html: инлайновые style/on* запрещены строгой CSP")
	}
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"} {
		if strings.Contains(js, bad) {
			t.Errorf("app.js использует %s", bad)
		}
	}
	// внешние ресурсы: допустимы только пространство имён SVG и ссылки на NVD (открываются пользователем, не подгружаются)
	urlRe := regexp.MustCompile(`https?://[^\s"')]+`)
	for name, src := range map[string]string{"index.html": html, "app.js": js, "app.css": css} {
		for _, u := range urlRe.FindAllString(src, -1) {
			if u == "http://www.w3.org/2000/svg" || strings.HasPrefix(u, "https://nvd.nist.gov/") || strings.Contains(u, "example.test") {
				continue
			}
			t.Errorf("%s: внешний URL %s", name, u)
		}
	}
	if strings.Contains(css, "@import") || strings.Contains(css, "url(") {
		t.Error("app.css подгружает внешние ресурсы")
	}
	for _, id := range []string{"tab-new", "tab-overview", "tab-diff", "dropzone", "modGrid", "chartBox", "dResult", "themeDark", "themeLight", "ovEmpty"} {
		if !strings.Contains(html, `id="`+id+`"`) {
			t.Errorf("index.html: нет элемента #%s", id)
		}
	}
	for _, m := range []string{"http_baseline", "tcp_banner", "tls_audit", "http_security", "auth_audit", "exposure_audit"} {
		if !strings.Contains(js, m+":") {
			t.Errorf("app.js: нет описания модуля %s", m)
		}
	}
	if !strings.Contains(uiCSP, "default-src 'self'") || !strings.Contains(uiCSP, "script-src 'self'") {
		t.Error("строгая CSP ослаблена")
	}
}
