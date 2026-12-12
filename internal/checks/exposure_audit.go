package checks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/scope"
)

// ExposureAudit — поиск открытых служебных файлов/интерфейсов и утечек отладочной информации
// (разделы 3.3–3.4 кейса). Только GET по фиксированному короткому списку путей строго внутри
// префикса URL цели, без рекурсии и перебора; редиректы не выполняются; калибровка soft-404;
// находка — только 200 OK с содержимым, проходящим детерминированный валидатор. Значения секретов
// в отчёт не попадают (только имена ключей/секций).
type ExposureAudit struct{}

const exposureAuditName = "exposure_audit"

func (ExposureAudit) Name() string { return exposureAuditName }

const exposureMaxBody = 256 * 1024

var (
	envKeyRe = regexp.MustCompile("^[A-Z][A-Z0-9_]{1,63}$")
	hex40Re  = regexp.MustCompile("^[0-9a-f]{40}$")
)

// soft404Probes — заведомо несуществующие пути для калибровки (внутри префикса).
var soft404Probes = []string{"__audit_soft404_probe_a7f3k9", "__audit_soft404_probe_b2m8q4.json"}

type softProfile struct {
	status int
	ct     string
	size   int
	hash   [32]byte
	low    string // тело в нижнем регистре (для проверки маркеров)
}

// normHash — SHA-256 тела с вырезанными пробным путём/именем (страницы часто вставляют запрошенный путь).
func normHash(body []byte, cut ...string) [32]byte {
	b := body
	for _, c := range cut {
		if c != "" {
			b = bytes.ReplaceAll(b, []byte(c), nil)
		}
	}
	return sha256.Sum256(b)
}

func isHTMLResponse(ct string, body []byte) bool {
	if strings.Contains(strings.ToLower(ct), "text/html") {
		return true
	}
	t := strings.ToLower(strings.TrimSpace(string(body[:min(len(body), 512)])))
	t = strings.TrimPrefix(t, "\ufeff")
	return strings.HasPrefix(t, "<!doctype") || strings.HasPrefix(t, "<html")
}

// exposureHit — результат валидатора служебного пути.
type exposureHit struct {
	title, component, description, rationale, recommendation, evidence string
	sev                                                                model.Severity
}

type exposureProbe struct {
	path     string
	validate func(ct string, body []byte, soft []softProfile) (exposureHit, bool)
}

func validateEnv(ct string, body []byte, _ []softProfile) (exposureHit, bool) {
	if isHTMLResponse(ct, body) {
		return exposureHit{}, false
	}
	var keys []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, _, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if ok && envKeyRe.MatchString(k) && !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	if len(keys) < 2 {
		return exposureHit{}, false
	}
	shown := keys
	if len(shown) > 30 {
		shown = shown[:30]
	}
	return exposureHit{
		title: "Открытый файл .env с переменными окружения", component: "Служебный файл .env", sev: model.SeverityHigh,
		description:    "Файл .env доступен по HTTP. Такие файлы обычно содержат пароли к БД, ключи API и секреты приложения. Значения в отчёт не выводятся.",
		rationale:      "Подтверждено содержимым: ответ 200 не является HTML и содержит строки KEY=VALUE. Прямое раскрытие конфигурации/секретов. CVSS не присваивается (нет CVE).",
		recommendation: "Немедленно закрыть доступ к .env на веб-сервере (вынести файл за пределы корня сайта, запретить dot-файлы: nginx — location ~ /\\. { deny all; }), сменить все секреты из файла.",
		evidence:       fmt.Sprintf("Ключи (%d): %s (значения скрыты)", len(keys), strings.Join(shown, ", ")),
	}, true
}

func validateGitHead(ct string, body []byte, _ []softProfile) (exposureHit, bool) {
	if isHTMLResponse(ct, body) {
		return exposureHit{}, false
	}
	first := strings.TrimSpace(strings.SplitN(string(body), "\n", 2)[0])
	if !strings.HasPrefix(first, "ref: refs/heads/") && !hex40Re.MatchString(first) {
		return exposureHit{}, false
	}
	if len(first) > 120 {
		first = first[:120]
	}
	return exposureHit{
		title: "Открытый репозиторий Git (.git/HEAD)", component: "Служебный каталог .git", sev: model.SeverityHigh,
		description:    "Файл .git/HEAD доступен по HTTP: вероятно, доступен весь каталог .git, из которого можно восстановить исходный код и историю (включая случайно закоммиченные секреты).",
		rationale:      "Подтверждено сигнатурой содержимого .git/HEAD. CVSS не присваивается (нет CVE).",
		recommendation: "Запретить доступ к .git на веб-сервере и не размещать репозиторий в корне сайта; проверить историю на секреты и сменить их.",
		evidence:       "первая строка: " + first,
	}, true
}

var appsettingsKeys = []string{"ConnectionStrings", "Logging", "AllowedHosts", "Kestrel", "Serilog", "Jwt", "Authentication"}

func validateAppsettings(ct string, body []byte, _ []softProfile) (exposureHit, bool) {
	if isHTMLResponse(ct, body) {
		return exposureHit{}, false
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return exposureHit{}, false
	}
	known := false
	sensitive := false
	for _, k := range appsettingsKeys {
		if _, ok := m[k]; ok {
			known = true
			if k == "ConnectionStrings" || k == "Jwt" || k == "Authentication" {
				sensitive = true
			}
		}
	}
	if !known {
		return exposureHit{}, false
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sev := model.SeverityMedium
	if sensitive {
		sev = model.SeverityHigh
	}
	return exposureHit{
		title: "Открытый файл конфигурации ASP.NET Core (appsettings)", component: "Служебный файл appsettings", sev: sev,
		description:    "Файл конфигурации appsettings доступен по HTTP. Он может содержать строки подключения к БД, ключи JWT и параметры аутентификации. Значения в отчёт не выводятся.",
		rationale:      "Подтверждено содержимым: валидный JSON с характерными ключами appsettings. High — при наличии ConnectionStrings/Jwt/Authentication, иначе medium. CVSS не присваивается (нет CVE).",
		recommendation: "Запретить выдачу appsettings*.json (не публиковать их в wwwroot, проверить StaticFileOptions/правила веб-сервера), сменить секреты из файла, хранить секреты в защищённом хранилище.",
		evidence:       fmt.Sprintf("JSON-объект, верхнеуровневые ключи (%d): %s (значения скрыты)", len(keys), strings.Join(keys, ", ")),
	}, true
}

// webConfigSections — характерные секции web.config (граница имени проверяется: <system.web не совпадает с <system.webServer).
var webConfigSections = []struct {
	name string
	re   *regexp.Regexp
}{
	{"<system.web>", regexp.MustCompile("(?i)<system\\.web[\\s>/]")},
	{"<system.webServer>", regexp.MustCompile("(?i)<system\\.webserver[\\s>/]")},
	{"<connectionStrings>", regexp.MustCompile("(?i)<connectionstrings[\\s>/]")},
	{"<appSettings>", regexp.MustCompile("(?i)<appsettings[\\s>/]")},
}

func validateWebConfig(ct string, body []byte, _ []softProfile) (exposureHit, bool) {
	if isHTMLResponse(ct, body) {
		return exposureHit{}, false
	}
	if !strings.Contains(strings.ToLower(string(body)), "<configuration") {
		return exposureHit{}, false
	}
	var found []string
	for _, sec := range webConfigSections {
		if sec.re.Match(body) {
			found = append(found, sec.name)
		}
	}
	if len(found) == 0 {
		return exposureHit{}, false
	}
	return exposureHit{
		title: "Открытый файл web.config", component: "Служебный файл web.config", sev: model.SeverityHigh,
		description:    "Файл web.config доступен по HTTP. Он может содержать строки подключения, ключи machineKey и параметры приложения. Значения в отчёт не выводятся.",
		rationale:      "Подтверждено содержимым: XML с корнем <configuration> и характерными секциями. CVSS не присваивается (нет CVE).",
		recommendation: "Проверить конфигурацию IIS (Request Filtering должен блокировать web.config), не выдавать файлы конфигурации статикой, сменить секреты.",
		evidence:       "найденные XML-секции: " + strings.Join(found, ", ") + " (значения скрыты)",
	}, true
}

func validateOpenAPI(ct string, body []byte, _ []softProfile) (exposureHit, bool) {
	if isHTMLResponse(ct, body) {
		return exposureHit{}, false
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return exposureHit{}, false
	}
	ver, kind := "", ""
	if v, ok := m["openapi"].(string); ok {
		ver, kind = v, "OpenAPI"
	} else if v, ok := m["swagger"].(string); ok {
		ver, kind = v, "Swagger"
	}
	if kind == "" {
		return exposureHit{}, false
	}
	paths, hasPaths := m["paths"].(map[string]any)
	if _, hasInfo := m["info"]; !hasPaths && !hasInfo {
		return exposureHit{}, false
	}
	if len(ver) > 20 {
		ver = ver[:20]
	}
	return exposureHit{
		title: "Открытая спецификация OpenAPI/Swagger", component: "Документация API", sev: model.SeverityLow,
		description:    "Машиночитаемая спецификация API доступна без аутентификации: она раскрывает перечень эндпоинтов и параметров, что упрощает поиск слабых мест.",
		rationale:      "Подтверждено содержимым (JSON с ключом openapi/swagger). Само по себе раскрытие спецификации — низкий риск. CVSS не присваивается (нет CVE).",
		recommendation: "Если API не публичный — закрыть спецификацию аутентификацией или отключить её в production.",
		evidence:       fmt.Sprintf("%s %s, путей (paths): %d", kind, ver, len(paths)),
	}, true
}

func docsUIValidator(markers []string, ui string) func(string, []byte, []softProfile) (exposureHit, bool) {
	return func(ct string, body []byte, soft []softProfile) (exposureHit, bool) {
		if !isHTMLResponse(ct, body) {
			return exposureHit{}, false
		}
		low := strings.ToLower(string(body))
		for _, mk := range markers {
			if !strings.Contains(low, mk) {
				continue
			}
			for _, sp := range soft {
				if strings.Contains(sp.low, mk) {
					return exposureHit{}, false // маркер есть и в soft-404 — не доказательство
				}
			}
			return exposureHit{
				title: "Открытый интерфейс документации API (Swagger UI / ReDoc)", component: "Документация API", sev: model.SeverityInfo,
				description:    "Интерфейс документации API (" + ui + ") доступен без аутентификации.",
				rationale:      "Подтверждено маркером страницы, отсутствующим в калибровочном ответе. Информационное наблюдение. CVSS не присваивается (нет CVE).",
				recommendation: "Если API не публичный — закрыть интерфейс документации аутентификацией или отключить в production.",
				evidence:       "маркер в HTML: " + mk,
			}, true
		}
		return exposureHit{}, false
	}
}

func validateNginxStatus(ct string, body []byte, _ []softProfile) (exposureHit, bool) {
	s := string(body)
	if isHTMLResponse(ct, body) || !strings.Contains(s, "Active connections:") || !strings.Contains(s, "server accepts handled requests") {
		return exposureHit{}, false
	}
	return exposureHit{
		title: "Открытая страница статуса nginx (stub_status)", component: "Служебная страница nginx_status", sev: model.SeverityLow,
		description:    "Страница stub_status доступна без ограничений и раскрывает сведения о нагрузке сервера.",
		rationale:      "Подтверждено сигнатурой stub_status. Раскрытие служебной информации, прямого воздействия нет. CVSS не присваивается (нет CVE).",
		recommendation: "Ограничить location со stub_status (allow 127.0.0.1; deny all;).",
		evidence:       "тело содержит «Active connections:» и «server accepts handled requests»",
	}, true
}

func validateMetrics(ct string, body []byte, _ []softProfile) (exposureHit, bool) {
	s := string(body)
	if isHTMLResponse(ct, body) || !strings.Contains(s, "# HELP ") || !strings.Contains(s, "# TYPE ") {
		return exposureHit{}, false
	}
	n := strings.Count(s, "# TYPE ")
	return exposureHit{
		title: "Открытые метрики Prometheus", component: "Служебная страница metrics", sev: model.SeverityLow,
		description:    "Эндпоинт метрик в формате Prometheus доступен без аутентификации и раскрывает внутренние показатели и имена компонентов.",
		rationale:      "Подтверждено форматом экспозиции Prometheus (# HELP / # TYPE). CVSS не присваивается (нет CVE).",
		recommendation: "Ограничить доступ к /metrics сетевыми правилами или аутентификацией.",
		evidence:       fmt.Sprintf("формат Prometheus, метрик (# TYPE): %d (значения не выводятся)", n),
	}, true
}

var exposureProbes = []exposureProbe{
	{".env", validateEnv},
	{".git/HEAD", validateGitHead},
	{"appsettings.json", validateAppsettings},
	{"appsettings.Development.json", validateAppsettings},
	{"web.config", validateWebConfig},
	{"swagger/v1/swagger.json", validateOpenAPI},
	{"openapi.json", validateOpenAPI},
	{"swagger/index.html", docsUIValidator([]string{"swagger-ui", "swaggeruibundle"}, "Swagger UI")},
	{"docs", docsUIValidator([]string{"swagger-ui", "swaggeruibundle"}, "Swagger UI")},
	{"redoc", docsUIValidator([]string{"redoc"}, "ReDoc")},
	{"nginx_status", validateNginxStatus},
	{"metrics", validateMetrics},
}

// Сигнатуры трассировок стека (аналог OWASP ZAP 10023/90022): строгие, многострочные, чтобы слово
// «panic» или «Exception» в обычном тексте не давало ложных срабатываний.
var (
	goPanicRe     = regexp.MustCompile(`(?m)^panic: .+`)
	goGoroutineRe = regexp.MustCompile(`(?m)^goroutine \d+ \[running\]:`)
	javaExcRe     = regexp.MustCompile(`(?m)^(?:Exception in thread "[^"]*" )?(?:[a-z][\w$]*\.)+[A-Z][\w$]*(?:Exception|Error)(?::|\s*$)`)
	javaFrameRe   = regexp.MustCompile(`(?m)^\s*at (?:[\w$]+\.)+[\w$<>]+\([\w$]+\.(?:java|kt|scala|groovy):\d+\)`)
	simpleTagRe   = regexp.MustCompile(`</?(?:b|strong|i|br|font)\b[^>]{0,40}>`)
	phpFatalRe    = regexp.MustCompile(`(?:PHP )?Fatal error:\s.{1,400}? in \S+\.php(?::\d+| on line \d+)`)
)

// debugSignature — строгие сигнатуры страниц отладки/трассировки стека.
func debugSignature(body []byte) string {
	s := html.UnescapeString(string(body))
	switch {
	case strings.Contains(s, "An unhandled exception occurred while processing the request") || strings.Contains(s, "DeveloperExceptionPageMiddleware"):
		return "ASP.NET Core Developer Exception Page"
	case strings.Contains(s, "Werkzeug Debugger"):
		return "Werkzeug Debugger (Flask)"
	case strings.Contains(s, "You're seeing this error because you have DEBUG = True"):
		return "Django DEBUG = True"
	case strings.Contains(s, "Traceback (most recent call last):"):
		return "Python Traceback"
	case goPanicRe.MatchString(s) && goGoroutineRe.MatchString(s):
		return "Go panic (stack trace)"
	case javaExcRe.MatchString(s) && len(javaFrameRe.FindAllStringIndex(s, 3)) >= 2:
		return "Java stack trace"
	case phpFatalRe.MatchString(simpleTagRe.ReplaceAllString(s, "")):
		return "PHP Fatal error"
	case strings.Contains(s, "Detailed Error Information") && strings.Contains(s, "Error Code") && (strings.Contains(s, "Module") || strings.Contains(s, "Notification")):
		return "IIS Detailed Errors"
	}
	return ""
}

// targetPrefix возвращает базовый префикс цели (без query/fragment, с завершающим "/").
func targetPrefix(t model.Target) (*url.URL, bool, error) {
	u, err := url.Parse(t.NormalizedURL)
	if err != nil {
		return nil, false, err
	}
	p := *u
	p.RawQuery, p.Fragment, p.RawFragment = "", "", ""
	esc := p.EscapedPath()
	sub := esc != "" && esc != "/"
	if esc == "" {
		esc = "/"
	}
	if !strings.HasSuffix(esc, "/") {
		esc += "/"
	}
	pp, err := url.Parse(p.Scheme + "://" + p.Host + esc)
	return pp, sub, err
}

// Run выполняет калибровку soft-404, проверку служебных путей и анализ отладочных страниц.
func (ExposureAudit) Run(ctx context.Context, target model.Target, cfg Config) (res model.CheckResult) {
	start := time.Now()
	res = model.CheckResult{Module: exposureAuditName, Status: model.CheckOK, Findings: []model.Finding{}, Services: []model.ServiceInfo{}}
	bo := &backoffTracker{}
	defer func() { bo.apply(&res); res.DurationMs = time.Since(start).Milliseconds() }()
	lim := func(s string, partial bool) {
		res.Limitation = joinLim(res.Limitation, s)
		if partial && res.Status == model.CheckOK {
			res.Status = model.CheckPartial
		}
	}
	prefix, sub, err := targetPrefix(target)
	if err != nil {
		res.Status, res.Error = model.CheckError, "некорректный URL цели: "+err.Error()
		return res
	}
	if sub {
		lim("Служебные пути проверялись строго внутри префикса URL цели; корневые пути хоста вне префикса не опрашивались", false)
	}
	port := urlPort(prefix.Scheme, prefix.Port(), target.TargetPort)
	observed := time.Now().UTC()
	add := func(f model.Finding) {
		f.TargetURL = target.NormalizedURL
		f.Module = exposureAuditName
		f.Port = port
		f.Status = model.StatusConfirmed
		f.ObservedAt = observed
		f.CVSSv31 = nil
		f.ID = model.MakeFindingID("EXP", f)
		res.Findings = append(res.Findings, f)
	}
	f := &scopedFetcher{target: target, cfg: cfg, follow: false, bo: bo}
	var debugHits []string
	checkDebug := func(u string, code int, body []byte) {
		if sig := debugSignature(body); sig != "" {
			debugHits = append(debugHits, fmt.Sprintf("сигнатура «%s»: GET %s -> HTTP %d", sig, u, code))
		}
	}

	// 1) Базовый GET на саму цель (для анализа отладочной информации).
	resp, body, err := f.get(ctx, target.NormalizedURL, exposureMaxBody)
	if err != nil {
		res.Status, res.Error = model.CheckError, "цель недоступна: "+err.Error()
		return res
	}
	checkDebug(target.NormalizedURL, resp.StatusCode, body)
	if f.certFallback {
		lim("сертификат не прошёл проверку, ответы получены с отключённой проверкой; проблему сертификата фиксирует модуль tls_audit", true)
	}

	probeURL := func(rel string) (*url.URL, bool) {
		u, perr := prefix.Parse(rel)
		if perr != nil || !scope.AllowRedirect(target, u) {
			return nil, false
		}
		return u, true
	}

	// 2) Калибровка soft-404.
	var soft []softProfile
	for _, pr := range soft404Probes {
		u, ok := probeURL(pr)
		if !ok {
			lim("калибровочный путь "+pr+" вне scope, калибровка неполная", true)
			continue
		}
		r2, b2, gerr := f.get(ctx, u.String(), exposureMaxBody)
		if gerr != nil {
			if ctx.Err() != nil {
				lim("проверка прервана: "+ctx.Err().Error(), true)
				return res
			}
			lim("калибровочный запрос не выполнен: "+gerr.Error(), true)
			continue
		}
		checkDebug(u.String(), r2.StatusCode, b2)
		soft = append(soft, softProfile{status: r2.StatusCode, ct: r2.Header.Get("Content-Type"), size: len(b2),
			hash: normHash(b2, u.Path, u.EscapedPath(), pr), low: strings.ToLower(string(b2))})
	}
	if len(soft) == 0 {
		lim("калибровка soft-404 не выполнена: служебные пути не проверялись (защита от ложных срабатываний)", true)
	} else {
		// 3) Служебные пути.
		for _, p := range exposureProbes {
			u, ok := probeURL(p.path)
			if !ok {
				lim("путь "+p.path+" вне scope и не проверялся", false)
				continue
			}
			r3, b3, gerr := f.get(ctx, u.String(), exposureMaxBody)
			if gerr != nil {
				if ctx.Err() != nil {
					lim("проверка прервана: "+ctx.Err().Error(), true)
					break
				}
				lim("путь "+p.path+": запрос не выполнен ("+gerr.Error()+")", true)
				continue
			}
			if r3.StatusCode != 200 {
				continue
			}
			h := normHash(b3, u.Path, u.EscapedPath(), p.path)
			same := false
			for _, sp := range soft {
				if sp.status == 200 && sp.hash == h {
					same = true
				}
			}
			if same {
				continue
			}
			hit, ok := p.validate(r3.Header.Get("Content-Type"), b3, soft)
			if !ok {
				continue
			}
			add(model.Finding{
				Component: hit.component, Title: hit.title, Severity: hit.sev,
				Description: hit.description, SeverityRationale: hit.rationale, Recommendation: hit.recommendation,
				Evidence: fmt.Sprintf("GET %s -> HTTP 200; Content-Type: %s; %s", u.String(), r3.Header.Get("Content-Type"), hit.evidence),
			})
		}
	}
	if len(debugHits) > 0 {
		add(model.Finding{
			Component: "Обработка ошибок", Title: "Раскрытие отладочной информации / трассировки стека",
			Description:       "Сервер возвращает страницу отладки или трассировку стека: она раскрывает внутренние пути, версии компонентов, фрагменты кода и иногда переменные окружения. Содержимое страницы в отчёт не копируется.",
			Severity:          model.SeverityMedium,
			SeverityRationale: "Подтверждено строгой сигнатурой страницы отладки в ответе сервера. CVSS не присваивается (нет CVE).",
			Evidence:          strings.Join(debugHits, "; "),
			Recommendation:    "Отключить режим разработки в production: ASP.NET Core — ASPNETCORE_ENVIRONMENT=Production и UseExceptionHandler; Django — DEBUG=False; Flask — debug=False; IIS — <httpErrors errorMode=\"DetailedLocalOnly\">.",
		})
	}
	return res
}
