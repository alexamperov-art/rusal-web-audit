package checks

// Пассивные правила в духе OWASP ZAP (passive scan rules), применяемые к УЖЕ полученному ответу
// GET / модуля http_security: ни одного дополнительного запроса. Правила, уже покрытые другими модулями,
// сюда не дублируются (стек-трейсы — exposure_audit.debugSignature, формы пароля по HTTP — auth_audit,
// заголовки раскрытия версий — http_baseline).

import (
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"rusal-web-audit/internal/model"
)

// zapHit — результат одного пассивного правила; http_security превращает его в Finding.
type zapHit struct {
	rule        string // аналог правила ZAP (для evidence/описания)
	title       string
	description string
	severity    model.Severity
	rationale   string
	evidence    string
	rec         string
}

const zapMaxBody = 512 * 1024

// ---------- CSP (ZAP 10055 «CSP: Wildcard Directive / unsafe-inline / unsafe-eval») ----------

// cspWeakness анализирует действующую для скриптов директиву (script-src, иначе default-src).
// Возвращает список проблем, уровень и имя директивы. 'unsafe-inline' нейтрализуется nonce/hash/
// 'strict-dynamic' (браузеры CSP2+ его игнорируют), источники-шаблоны (*, http:, https:, data:) —
// 'strict-dynamic'; 'unsafe-eval' ничем не нейтрализуется.
func cspWeakness(csp string) (issues []string, sev model.Severity, dir string) {
	dirs := map[string][]string{}
	for _, d := range strings.Split(csp, ";") {
		f := strings.Fields(strings.ToLower(strings.TrimSpace(d)))
		if len(f) == 0 {
			continue
		}
		if _, dup := dirs[f[0]]; !dup {
			dirs[f[0]] = f[1:]
		}
	}
	dir = "script-src"
	src, ok := dirs[dir]
	if !ok {
		dir = "default-src"
		if src, ok = dirs[dir]; !ok {
			return nil, "", ""
		}
	}
	var inline, eval, nonceHash, strictDyn bool
	var wild []string
	for _, tok := range src {
		switch {
		case tok == "'unsafe-inline'":
			inline = true
		case tok == "'unsafe-eval'":
			eval = true
		case tok == "'strict-dynamic'":
			strictDyn = true
		case strings.HasPrefix(tok, "'nonce-") || strings.HasPrefix(tok, "'sha256-") || strings.HasPrefix(tok, "'sha384-") || strings.HasPrefix(tok, "'sha512-"):
			nonceHash = true
		case tok == "*" || tok == "http:" || tok == "https:" || tok == "data:" || tok == "http://*" || tok == "https://*":
			wild = append(wild, tok)
		}
	}
	if len(wild) > 0 && !strictDyn {
		issues = append(issues, "источник-шаблон "+strings.Join(wild, " ")+" (скрипты разрешены с любого хоста/схемы)")
		sev = model.SeverityMedium
	}
	if inline && !nonceHash && !strictDyn {
		issues = append(issues, "'unsafe-inline' (встроенные скрипты и обработчики событий)")
	}
	if eval {
		issues = append(issues, "'unsafe-eval' (eval/new Function)")
	}
	if len(issues) > 0 && sev == "" {
		sev = model.SeverityLow
	}
	return issues, sev, dir
}

// ---------- Mixed Content (ZAP 10040 «Secure Pages Include Mixed Content») ----------

var (
	mixedTagRe  = regexp.MustCompile(`(?is)<(script|link|iframe|frame|object|embed|form|img|audio|video|source)\b[^>]*>`)
	formCloseRe = regexp.MustCompile(`(?i)</form\s*>`)
	pwInputRe   = regexp.MustCompile(`(?is)<input\b[^>]*\btype\s*=\s*["']?password\b`)
)

// mixedStrip — вариант stripInert для Mixed Content: открывающий тег <script ...> сохраняется (нужен
// его src), а тело и закрывающий тег скрипта затираются; комментарии, <template>, <noscript>, <textarea>,
// <style> затираются целиком. Длина строки сохраняется.
func mixedStrip(body string) string {
	low := strings.ToLower(body)
	b := []byte(body)
	blank := func(from, to int) {
		for i := from; i < to && i < len(b); i++ {
			if b[i] != '\n' {
				b[i] = ' '
			}
		}
	}
	pos := 0
	for pos < len(low) {
		i := strings.IndexByte(low[pos:], '<')
		if i < 0 {
			break
		}
		start := pos + i
		rest := low[start:]
		if strings.HasPrefix(rest, "<!--") {
			end := strings.Index(rest[4:], "-->")
			if end < 0 {
				blank(start, len(b))
				break
			}
			blank(start, start+4+end+3)
			pos = start + 4 + end + 3
			continue
		}
		matched := false
		for _, tag := range []string{"script", "style", "template", "textarea", "noscript"} {
			if !strings.HasPrefix(rest[1:], tag) {
				continue
			}
			if bi := 1 + len(tag); bi < len(rest) {
				if c := rest[bi]; c != ' ' && c != '>' && c != '\t' && c != '\n' && c != '\r' && c != '/' {
					continue
				}
			}
			from := start
			if tag == "script" {
				gt := strings.IndexByte(rest, '>')
				if gt < 0 {
					blank(start, len(b))
					return string(b)
				}
				from = start + gt + 1 // открывающий тег остаётся
			}
			closeIdx := strings.Index(low[from:], "</"+tag)
			if closeIdx < 0 {
				blank(from, len(b))
				return string(b)
			}
			endAbs := from + closeIdx + len(tag) + 2
			if gt := strings.IndexByte(low[from+closeIdx:], '>'); gt >= 0 {
				endAbs = from + closeIdx + gt + 1
			}
			blank(from, endAbs)
			pos = endAbs
			matched = true
			break
		}
		if !matched {
			pos = start + 1
		}
	}
	return string(b)
}

func isPlainHTTP(raw string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(raw)), "http://")
}

// mixedContent ищет активное и пассивное (img, audio, video, source) смешанное содержимое и формы с action по http:// на HTTPS-странице.
// Комментарии, <template>, <noscript>, <textarea>, <style> и тела скриптов предварительно вырезаются (mixedStrip).
// Формы с полем пароля пропускаются — их отправку по HTTP фиксирует auth_audit.
func mixedContent(body string) (active, forms, passive []string) {
	s := mixedStrip(body)
	for _, loc := range mixedTagRe.FindAllStringSubmatchIndex(s, -1) {
		tag := strings.ToLower(s[loc[2]:loc[3]])
		a := parseTagAttrs(s[loc[0]:loc[1]])
		switch tag {
		case "script", "iframe", "frame", "embed":
			if isPlainHTTP(a["src"]) {
				active = append(active, "<"+tag+" src="+clipBasis(a["src"], 120)+">")
			}
		case "object":
			if isPlainHTTP(a["data"]) {
				active = append(active, "<object data="+clipBasis(a["data"], 120)+">")
			}
		case "link":
			rel := " " + strings.ToLower(a["rel"]) + " "
			if strings.Contains(rel, " stylesheet ") && isPlainHTTP(a["href"]) {
				active = append(active, "<link rel=stylesheet href="+clipBasis(a["href"], 120)+">")
			}
		case "img", "audio", "video", "source":
			if isPlainHTTP(a["src"]) {
				passive = append(passive, "<"+tag+" src="+clipBasis(a["src"], 120)+">")
			}
		case "form":
			if !isPlainHTTP(a["action"]) {
				continue
			}
			rest := s[loc[1]:]
			if c := formCloseRe.FindStringIndex(rest); c != nil {
				rest = rest[:c[0]]
			}
			if pwInputRe.MatchString(rest) {
				continue
			}
			forms = append(forms, "<form action="+clipBasis(a["action"], 120)+">")
		}
	}
	return dedupStrings(active), dedupStrings(forms), dedupStrings(passive)
}

// ---------- Private IP Disclosure (ZAP 2) ----------

var zapIPHeaders = []string{"X-Backend-Server", "X-Upstream", "Content-Location", "Via", "X-Real-Server"}
var ipv4Re = regexp.MustCompile(`(?:^|[^0-9.])((?:\d{1,3}\.){3}\d{1,3})(?:[^0-9.]|$)`)

// privateIPHeaders возвращает «Заголовок: IP» для частных (RFC 1918) IPv4 в технических заголовках.
// IP, совпадающий с адресом самой цели, не считается раскрытием.
func privateIPHeaders(h http.Header, targetHost string) []string {
	var out []string
	for _, name := range zapIPHeaders {
		for _, v := range h.Values(name) {
			for _, m := range ipv4Re.FindAllStringSubmatch(v, -1) {
				ip := net.ParseIP(m[1])
				if ip == nil || ip.To4() == nil || !ip.IsPrivate() || m[1] == targetHost {
					continue
				}
				out = append(out, name+": "+m[1])
			}
		}
	}
	sort.Strings(out)
	return dedupStrings(out)
}

// zapPassiveRules — точка входа; resp/body — уже полученный ответ GET (2xx).
func zapPassiveRules(resp *http.Response, body []byte, final *url.URL, isHTML bool) []zapHit {
	var hits []zapHit
	if ips := privateIPHeaders(resp.Header, final.Hostname()); len(ips) > 0 {
		hits = append(hits, zapHit{
			rule: "ZAP 2", title: "Раскрытие внутреннего IP-адреса в заголовках ответа",
			description: "Технические заголовки ответа содержат частные (RFC 1918) IPv4-адреса внутренней инфраструктуры (бэкенд, upstream, прокси). Это облегчает разведку внутренней сети.",
			severity:    model.SeverityLow,
			rationale:   "Подтверждено значением заголовка; само по себе не даёт доступа, но раскрывает топологию. CVSS не присваивается (нет CVE).",
			evidence:    strings.Join(ips, "; "),
			rec:         "Удалять/переписывать технические заголовки на обратном прокси (proxy_hide_header, Header unset) и не передавать внутренние адреса клиентам.",
		})
	}
	if tok, link := resp.Header.Get("X-Debug-Token"), resp.Header.Get("X-Debug-Token-Link"); tok != "" || link != "" {
		ev := []string{}
		if tok != "" {
			ev = append(ev, "X-Debug-Token: "+clipBasis(tok, 40))
		}
		if link != "" {
			ev = append(ev, "X-Debug-Token-Link: "+clipBasis(link, 120))
		}
		if sc := resp.Header.Get("X-Symfony-Cache"); sc != "" {
			ev = append(ev, "X-Symfony-Cache: "+clipBasis(sc, 80))
		}
		hits = append(hits, zapHit{
			rule: "ZAP 10023/10056", title: "Включён отладочный профилировщик (заголовки X-Debug-Token)",
			description: "Ответ содержит заголовки Symfony Web Profiler: приложение работает в debug-режиме, а профилировщик по ссылке может раскрывать запросы, конфигурацию, переменные окружения и SQL-запросы. Ссылка не открывалась.",
			severity:    model.SeverityMedium,
			rationale:   "Подтверждено заголовками ответа; содержимое профилировщика не запрашивалось (пассивная проверка). Debug-режим в production часто раскрывает секреты. CVSS не присваивается (нет CVE).",
			evidence:    strings.Join(ev, "; "),
			rec:         "Отключить debug и WebProfilerBundle в production (APP_ENV=prod, APP_DEBUG=0), убрать маршруты /_profiler.",
		})
	}
	if !isHTML {
		return hits
	}
	page := string(body)
	if strings.EqualFold(final.Scheme, "https") {
		active, forms, passive := mixedContent(page)
		if len(active) > 0 {
			hits = append(hits, zapHit{
				rule: "ZAP 10040", title: "HTTPS-страница загружает активное содержимое по HTTP (Mixed Content)",
				description: "Страница, полученная по HTTPS, подключает скрипты/стили/фреймы по незащищённому http://. Злоумышленник в сети может подменить такой ресурс и выполнить код в контексте страницы; современные браузеры блокируют такие ресурсы, ломая страницу.",
				severity:    model.SeverityMedium,
				rationale:   "Подтверждено разметкой страницы (комментарии и неактивные блоки исключены). Подмена активного содержимого = выполнение кода. CVSS не присваивается (нет CVE).",
				evidence:    strings.Join(active, "; "),
				rec:         "Загружать все ресурсы по https:// (или относительными URL), добавить CSP upgrade-insecure-requests / block-all-mixed-content.",
			})
		}
		if len(passive) > 0 {
			hits = append(hits, zapHit{
				rule: "ZAP 10040", title: "HTTPS-страница загружает изображения или медиа по HTTP (пассивный Mixed Content)",
				description: "Страница, полученная по HTTPS, подключает изображения, аудио или видео по незащищённому http://. Ресурс можно подменить или прочитать в сети; выполнить код через него нельзя. Часть браузеров автоматически повышает такие запросы до HTTPS или блокирует их.",
				severity:    model.SeverityLow,
				rationale:   "Подтверждено разметкой страницы (комментарии и неактивные блоки исключены). Подмена пассивного содержимого искажает страницу, но не выполняет код. CVSS не присваивается (нет CVE).",
				evidence:    strings.Join(passive, "; "),
				rec:         "Загружать изображения и медиа по https:// (или относительными URL), добавить CSP upgrade-insecure-requests.",
			})
		}
		if len(forms) > 0 {
			hits = append(hits, zapHit{
				rule: "ZAP 10040", title: "Форма на HTTPS-странице отправляется по HTTP",
				description: "Форма на HTTPS-странице указывает action с http://: введённые данные уходят в открытом виде. Формы с паролем учитывает модуль auth_audit.",
				severity:    model.SeverityLow,
				rationale:   "Подтверждено атрибутом action; данные формы (без пароля) передаются без шифрования. CVSS не присваивается (нет CVE).",
				evidence:    strings.Join(forms, "; "),
				rec:         "Указать action с https:// или относительный путь.",
			})
		}
	}
	if len(passwordForms(page)) > 0 {
		cc := strings.ToLower(strings.Join(resp.Header.Values("Cache-Control"), ", "))
		if !strings.Contains(cc, "no-store") {
			shown := "отсутствует"
			if cc != "" {
				shown = clipBasis(cc, 120)
			}
			hits = append(hits, zapHit{
				rule: "ZAP 10015", title: "Страница с формой пароля кэшируется (нет Cache-Control: no-store)",
				description: "Страница содержит форму ввода пароля, но ответ не запрещает сохранение в кэш (no-store): страница может остаться в кэше браузера или промежуточного прокси на общем компьютере.",
				severity:    model.SeverityLow,
				rationale:   "Подтверждено заголовками и разметкой; риск зависит от общих устройств/прокси. CVSS не присваивается (нет CVE).",
				evidence:    "форма с <input type=password>; Cache-Control: " + shown,
				rec:         "Отдавать страницы входа и с персональными данными с Cache-Control: no-store (и Pragma: no-cache для старых прокси).",
			})
		}
	}
	return hits
}
