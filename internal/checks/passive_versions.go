package checks

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"rusal-web-audit/internal/model"
)

// Пассивное извлечение версий ПО из УЖЕ полученного ответа (заголовки, HTML главной страницы, тело страницы ошибки).
// Никаких дополнительных запросов: модуль http_baseline передаёт сюда заголовки и ограниченно прочитанное тело.
// Принцип — ноль ложных срабатываний: версия берётся только из однозначных форматов, иначе компонент не создаётся.

// detected — найденный компонент (без порта; порт проставляет вызывающий модуль).
type detected struct {
	Product string // человекочитаемое имя
	Version string
	Kind    string
	Basis   string
	Header  string // для заголовков — имя заголовка (для находки о раскрытии версии)
}

func (d detected) component(port int) model.ComponentInfo {
	return model.ComponentInfo{Port: port, Product: d.Product, Version: d.Version, Kind: d.Kind, Basis: d.Basis}
}

var (
	strictVerRe  = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,4}$`)      // строго X.Y.Z
	jenkinsVerRe = regexp.MustCompile(`^\d{1,2}\.\d{1,4}(?:\.\d{1,3})?$`) // weekly 2.441 / LTS 2.426.3
	grafanaVerRe = regexp.MustCompile(`^v?(\d{1,3}\.\d{1,3}\.\d{1,3})$`)
	aspnetVerRe  = regexp.MustCompile(`^\d{1,2}\.\d{1,2}(?:\.\d{1,6}){0,2}$`)
	// Via: «1.1 squid/5.7», «1.1 proxy.local (squid/3.5.27)». Только известные прокси/серверы.
	viaRe = regexp.MustCompile(`(?i)(?:^|[\s(,])(squid|varnish|nginx|apache|haproxy|envoy|traefik|caddy)/(\d{1,4}(?:\.\d{1,4}){1,3})(?:$|[\s),;])`)
	// Генератор (meta generator / X-Generator / X-Powered-CMS): имя из белого списка + версия X.Y или X.Y.Z.
	generatorRe = regexp.MustCompile(`(?i)^\s*(WordPress|Drupal|Joomla!?|MediaWiki|Hugo|TYPO3(?:\s+CMS)?|Ghost|DokuWiki|Jekyll|Hexo|Gatsby)\s+v?(\d{1,4}\.\d{1,4}(?:\.\d{1,4})?)(?:$|[^\d.])`)
)

var viaNames = map[string]string{"squid": "Squid", "varnish": "Varnish", "nginx": "nginx", "apache": "Apache HTTP Server",
	"haproxy": "HAProxy", "envoy": "Envoy", "traefik": "Traefik", "caddy": "Caddy"}

var generatorNames = map[string]string{"wordpress": "WordPress", "drupal": "Drupal", "joomla": "Joomla", "joomla!": "Joomla",
	"mediawiki": "MediaWiki", "hugo": "Hugo", "typo3": "TYPO3", "typo3 cms": "TYPO3", "ghost": "Ghost", "dokuwiki": "DokuWiki",
	"jekyll": "Jekyll", "hexo": "Hexo", "gatsby": "Gatsby"}

// parseGenerator разбирает значение генератора («WordPress 6.4.2», «MediaWiki 1.39.5»).
func parseGenerator(v string) (name, ver string, ok bool) {
	m := generatorRe.FindStringSubmatch(v)
	if m == nil {
		return "", "", false
	}
	key := strings.ToLower(strings.Join(strings.Fields(m[1]), " "))
	n, ok := generatorNames[key]
	if !ok {
		return "", "", false
	}
	return n, m[2], true
}

func clipBasis(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// headerComponents — версии из дополнительных заголовков ответа (Server и X-Powered-By разбираются отдельно, как раньше).
func headerComponents(h http.Header) []detected {
	var out []detected
	hb := func(name, val string) string { return "HTTP header " + name + ": " + clipBasis(val, 120) }
	for _, via := range h.Values("Via") {
		for _, m := range viaRe.FindAllStringSubmatch(via, -1) {
			out = append(out, detected{Product: viaNames[strings.ToLower(m[1])], Version: m[2], Kind: model.ComponentFromHeader, Basis: hb("Via", via), Header: "Via"})
		}
	}
	for _, name := range []string{"X-Generator", "X-Powered-CMS"} {
		if v := strings.TrimSpace(h.Get(name)); v != "" {
			if n, ver, ok := parseGenerator(v); ok {
				out = append(out, detected{Product: n, Version: ver, Kind: model.ComponentFromHeader, Basis: hb(name, v), Header: name})
			}
		}
	}
	if v := strings.TrimSpace(h.Get("X-Jenkins")); jenkinsVerRe.MatchString(v) {
		out = append(out, detected{Product: "Jenkins", Version: v, Kind: model.ComponentFromHeader, Basis: hb("X-Jenkins", v), Header: "X-Jenkins"})
	}
	if v := strings.TrimSpace(h.Get("X-Grafana-Version")); grafanaVerRe.MatchString(v) {
		out = append(out, detected{Product: "Grafana", Version: grafanaVerRe.FindStringSubmatch(v)[1], Kind: model.ComponentFromHeader, Basis: hb("X-Grafana-Version", v), Header: "X-Grafana-Version"})
	}
	if v := strings.TrimSpace(h.Get("X-AspNet-Version")); aspnetVerRe.MatchString(v) {
		out = append(out, detected{Product: "ASP.NET", Version: v, Kind: model.ComponentFromHeader, Basis: hb("X-AspNet-Version", v)})
	}
	if v := strings.TrimSpace(h.Get("X-AspNetMvc-Version")); aspnetVerRe.MatchString(v) {
		out = append(out, detected{Product: "ASP.NET MVC", Version: v, Kind: model.ComponentFromHeader, Basis: hb("X-AspNetMvc-Version", v)})
	}
	return out
}

// jsLibs — белый список клиентских библиотек: имя файла/пакета (в нижнем регистре) -> отображаемое имя.
var jsLibs = map[string]string{
	"jquery": "jQuery", "bootstrap": "Bootstrap", "twitter-bootstrap": "Bootstrap", "lodash": "Lodash",
	"angular": "AngularJS", "angularjs": "AngularJS", "angular.js": "AngularJS", "moment": "Moment.js", "moment.js": "Moment.js",
	"ckeditor": "CKEditor", "ckeditor4": "CKEditor", "swagger-ui": "Swagger UI", "swagger-ui-dist": "Swagger UI",
	"vue": "Vue.js", "vue.js": "Vue.js", "react": "React", "react-dom": "React",
}

// Суффиксы сборок, которые не меняют библиотеку: jquery-3.4.1.slim.min.js, bootstrap.bundle.min.js, react-dom.production.min.js.
var buildSuffixes = []string{".min", "-min", ".slim", ".bundle", "-bundle", ".esm", ".prod", ".production", ".development", ".global", ".runtime", ".umd", "-standalone-preset", "-standalone"}

// libBase — имя библиотеки из имени файла без расширения и суффиксов сборки; ext — js/css.
func libBase(file string) (base string, ok bool) {
	f := strings.ToLower(file)
	switch {
	case strings.HasSuffix(f, ".js"):
		f = strings.TrimSuffix(f, ".js")
	case strings.HasSuffix(f, ".mjs"):
		f = strings.TrimSuffix(f, ".mjs")
	case strings.HasSuffix(f, ".css"):
		f = strings.TrimSuffix(f, ".css")
	default:
		return "", false
	}
	for changed := true; changed; {
		changed = false
		for _, s := range buildSuffixes {
			if strings.HasSuffix(f, s) && len(f) > len(s) {
				f, changed = strings.TrimSuffix(f, s), true
			}
		}
	}
	return f, true
}

// fileVerRe: «jquery-3.4.1», «bootstrap.4.3.1», «lodash@4.17.11», «vue-v2.6.10» (после снятия расширения и суффиксов).
var fileVerRe = regexp.MustCompile(`^([a-z][a-z0-9.\-]*?)[-.@_]v?(\d{1,4}\.\d{1,4}\.\d{1,4})$`)

// assetVersion определяет (библиотека, версия) по URL скрипта/стиля. Только белый список и только строгий X.Y.Z
// в имени файла, в сегменте пути (cdnjs: /jquery/3.4.1/jquery.min.js; npm-CDN: /bootstrap@4.3.1/dist/…)
// или в ?ver=/?v= у файла самой библиотеки (jquery.min.js?ver=3.4.1). Хэши и метки времени отвергаются.
func assetVersion(raw string) (lib, ver, how string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Path == "" {
		return "", "", "", false
	}
	p := u.Path
	file := path.Base(p)
	base, isAsset := libBase(file)
	if !isAsset {
		return "", "", "", false
	}
	// 1. Версия в имени файла.
	if m := fileVerRe.FindStringSubmatch(base); m != nil {
		if n, ok := jsLibs[m[1]]; ok {
			return n, m[2], "имя файла", true
		}
		return "", "", "", false
	}
	n, known := jsLibs[base]
	if !known {
		return "", "", "", false // имя файла не из белого списка (app.a1b2c3.js, main.js …) — версию не ищем
	}
	segs := strings.Split(strings.Trim(p, "/"), "/")
	segs = segs[:len(segs)-1]
	for i, s := range segs {
		s = strings.ToLower(s)
		// 2. npm-CDN: «bootstrap@4.3.1», «@4.3.1» не допускается без имени.
		if at := strings.LastIndex(s, "@"); at > 0 {
			if ln, ok := jsLibs[s[:at]]; ok && ln == n && strictVerRe.MatchString(s[at+1:]) {
				return n, s[at+1:], "сегмент пути " + s, true
			}
		}
		// 3. cdnjs/googleapis: «…/jquery/3.4.1/jquery.min.js».
		if ln, ok := jsLibs[s]; ok && ln == n && i+1 < len(segs) {
			if v := strings.TrimPrefix(strings.ToLower(segs[i+1]), "v"); strictVerRe.MatchString(v) {
				return n, v, "сегмент пути " + s + "/" + segs[i+1], true
			}
		}
	}
	// 4. Параметр версии у файла самой библиотеки.
	q := u.Query()
	for _, k := range []string{"ver", "v", "version"} {
		if v := q.Get(k); strictVerRe.MatchString(v) {
			return n, v, "параметр ?" + k + "=", true
		}
	}
	return "", "", "", false
}

var (
	tagRe      = regexp.MustCompile(`(?is)<(meta|script|link)\b([^>]{0,1000})>`)
	attrRe     = regexp.MustCompile(`(?is)([a-z][a-z0-9_:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	maxHTMLTag = 400
)

func tagAttrs(s string) map[string]string {
	out := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(s, -1) {
		k := strings.ToLower(m[1])
		if _, dup := out[k]; dup {
			continue
		}
		out[k] = html.UnescapeString(m[2] + m[3] + m[4])
	}
	return out
}

// assetLabel — что показать в basis: хост (если внешний) и путь, без строки запроса (кроме параметра версии).
func assetLabel(raw, how string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	s := u.Path
	if u.Host != "" {
		s = u.Host + s
	}
	if strings.HasPrefix(how, "параметр ?") {
		k := strings.TrimSuffix(strings.TrimPrefix(how, "параметр ?"), "=")
		s += "?" + k + "=" + u.Query().Get(k)
	}
	return clipBasis(s, 120)
}

// htmlComponents — <meta name="generator"> и <script src>/<link href> библиотек из белого списка.
func htmlComponents(body []byte) []detected {
	var out []detected
	seen := map[string]bool{}
	add := func(d detected) {
		k := d.Product + "|" + d.Version + "|" + d.Kind
		if !seen[k] {
			seen[k] = true
			out = append(out, d)
		}
	}
	for i, m := range tagRe.FindAllSubmatch(body, -1) {
		if i >= maxHTMLTag {
			break
		}
		a := tagAttrs(string(m[2]))
		switch strings.ToLower(string(m[1])) {
		case "meta":
			if strings.EqualFold(strings.TrimSpace(a["name"]), "generator") {
				if n, v, ok := parseGenerator(a["content"]); ok {
					add(detected{Product: n, Version: v, Kind: model.ComponentFromHTMLMeta,
						Basis: `HTML <meta name="generator">: ` + clipBasis(a["content"], 100)})
				}
			}
		case "script":
			if lib, ver, how, ok := assetVersion(a["src"]); ok {
				add(detected{Product: lib, Version: ver, Kind: model.ComponentFromHTMLAsset,
					Basis: fmt.Sprintf("HTML <script src>: %s (версия: %s)", assetLabel(a["src"], how), how)})
			}
		case "link":
			if lib, ver, how, ok := assetVersion(a["href"]); ok {
				add(detected{Product: lib, Version: ver, Kind: model.ComponentFromHTMLAsset,
					Basis: fmt.Sprintf("HTML <link href>: %s (версия: %s)", assetLabel(a["href"], how), how)})
			}
		}
	}
	return out
}

// Подписи стандартных страниц ошибок.
var footerRes = []struct {
	re      *regexp.Regexp
	product string
}{
	{regexp.MustCompile(`(?i)<center>\s*nginx/(\d{1,3}\.\d{1,3}\.\d{1,3})\s*</center>`), "nginx"},
	{regexp.MustCompile(`(?i)<address>\s*Apache/(\d{1,3}\.\d{1,3}\.\d{1,3})\b[^<]{0,200}</address>`), "Apache HTTP Server"},
	{regexp.MustCompile(`(?i)\bApache Tomcat/(\d{1,3}\.\d{1,3}\.\d{1,3})(?:$|[^\d.\-])`), "Apache Tomcat"},
	{regexp.MustCompile(`(?i)\bPowered by Jetty:// (\d{1,3}\.\d{1,3}\.\d{1,3})(?:\.v\d{8})?`), "Jetty"},
	{regexp.MustCompile(`(?i)\bJetty\((\d{1,3}\.\d{1,3}\.\d{1,3})(?:\.v\d{8})?[^)]{0,40}\)`), "Jetty"},
}

// errorStatusesWithFooter — статусы, у которых разбирается подпись стандартной страницы ошибки.
var errorStatusesWithFooter = map[int]bool{400: true, 401: true, 403: true, 404: true, 405: true, 500: true, 502: true, 503: true, 504: true}

// errorPageComponents — продукт и версия из подписи стандартной страницы ошибки (только для 4xx/5xx).
func errorPageComponents(status int, body []byte) []detected {
	if !errorStatusesWithFooter[status] {
		return nil
	}
	var out []detected
	seen := map[string]bool{}
	for _, f := range footerRes {
		m := f.re.FindSubmatch(body)
		if m == nil {
			continue
		}
		k := f.product + "|" + string(m[1])
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, detected{Product: f.product, Version: string(m[1]), Kind: model.ComponentFromErrorPage,
			Basis: fmt.Sprintf("HTTP error body footer (HTTP %d): %s", status, clipBasis(html.UnescapeString(stripTags(string(m[0]))), 100))})
	}
	return out
}

var stripTagsRe = regexp.MustCompile(`<[^>]*>`)

func stripTags(s string) string { return strings.TrimSpace(stripTagsRe.ReplaceAllString(s, " ")) }
