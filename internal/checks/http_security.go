package checks

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/scope"
)

// HTTPSecurity — модуль расширенных проверок HTTP (раздел 3.3 кейса): CSP, Referrer-Policy,
// Permissions-Policy, слабый HSTS, флаги cookies, безопасная CORS-проверка, методы OPTIONS/TRACE.
// Не дублирует то, что уже делает http_baseline (X-Content-Type-Options, X-Frame-Options, отсутствие HSTS).
// Запросов не более четырёх (GET, GET с Origin, OPTIONS, TRACE); каждый ждёт лимитер.
type HTTPSecurity struct{}

const httpSecurityName = "http_security"

func (HTTPSecurity) Name() string { return httpSecurityName }

const (
	corsProbeOrigin  = "https://audit-cors-check.invalid"
	traceProbeHeader = "X-Audit-Trace-Probe"
	hstsMinMaxAge    = 15552000 // 180 дней
)

var hstsMaxAgeRe = regexp.MustCompile("(?i)max-age\\s*=\\s*\"?(\\d+)")

// Run выполняет проверки. Тело ответа не анализируется (читается ограниченно).
func (HTTPSecurity) Run(ctx context.Context, target model.Target, cfg Config) (res model.CheckResult) {
	start := time.Now()
	res = model.CheckResult{Module: httpSecurityName, Status: model.CheckOK, Findings: []model.Finding{}, Services: []model.ServiceInfo{}}
	bo := &backoffTracker{}
	defer func() { bo.apply(&res); res.DurationMs = time.Since(start).Milliseconds() }()

	var blockedRedirect string
	var redirectLimit bool
	newClient := func(insecure, follow bool) *http.Client {
		tr := &http.Transport{
			Proxy: nil, DisableKeepAlives: true,
			TLSHandshakeTimeout: cfg.Timeout, ResponseHeaderTimeout: cfg.Timeout,
			TLSClientConfig: &tls.Config{RootCAs: cfg.RootCAs, InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS10}, // #nosec G402 — только чтение заголовков после отказа проверки сертификата
		}
		return &http.Client{
			Transport: tr, Timeout: cfg.Timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if !follow {
					return http.ErrUseLastResponse
				}
				if !scope.AllowRedirect(target, req.URL) {
					blockedRedirect = req.URL.String()
					return http.ErrUseLastResponse
				}
				if len(via) >= maxRedirects {
					redirectLimit = true
					return http.ErrUseLastResponse
				}
				return cfg.Wait(req.Context())
			},
		}
	}
	do := func(client *http.Client, method, rawURL string, hdr map[string]string) (*http.Response, error) {
		if err := cfg.Wait(ctx); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", uaOf(cfg))
		req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		bo.note429(cfg, resp)
		return resp, err
	}

	insecure := false
	resp, err := do(newClient(false, true), http.MethodGet, target.NormalizedURL, nil)
	if err != nil && target.Scheme == "https" && isCertError(err) {
		insecure = true
		resp, err = do(newClient(true, true), http.MethodGet, target.NormalizedURL, nil)
	}
	if err != nil {
		if pausedOut(&res, err) {
			return res
		}
		res.Status, res.Error = model.CheckError, "цель недоступна: "+err.Error()
		return res
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))

	lim := func(s string) {
		res.Status = model.CheckPartial
		res.Limitation = joinLim(res.Limitation, s)
	}
	if insecure {
		lim("сертификат не прошёл проверку, заголовки получены с отключённой проверкой; проблему сертификата фиксирует модуль tls_audit")
	}
	if blockedRedirect != "" {
		lim("редирект на " + blockedRedirect + " не выполнен — вне scope (хост, порт из AllowedPorts или путь цели не совпадают)")
	}
	if redirectLimit {
		lim(fmt.Sprintf("превышен лимит редиректов (%d)", maxRedirects))
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		lim(fmt.Sprintf("итоговый ответ — редирект HTTP %d, проверки заголовков, cookies, CORS и методов не выполнялись", resp.StatusCode))
		return res
	}
	if resp.StatusCode >= 400 {
		lim(fmt.Sprintf("Ответ HTTP %d: проверки заголовков, cookies, CORS и методов пропущены во избежание ложных срабатываний", resp.StatusCode))
		return res
	}

	final := resp.Request.URL
	finalScheme := strings.ToLower(final.Scheme)
	finalPort := target.TargetPort
	if p := final.Port(); p != "" {
		if n, perr := strconv.Atoi(p); perr == nil {
			finalPort = n
		}
	} else if finalScheme == "https" {
		finalPort = 443
	} else if finalScheme == "http" {
		finalPort = 80
	}
	observed := time.Now().UTC()
	add := func(f model.Finding) {
		f.TargetURL = target.NormalizedURL
		f.Module = httpSecurityName
		f.Port = finalPort
		f.ObservedAt = observed
		f.CVSSv31 = nil
		f.ID = model.MakeFindingID("HS", f)
		res.Findings = append(res.Findings, f)
	}
	mkEv := func(extra string) string {
		return fmt.Sprintf("GET %s -> HTTP %d. %s", final.String(), resp.StatusCode, extra)
	}
	ct := resp.Header.Get("Content-Type")
	isHTML := strings.Contains(strings.ToLower(ct), "text/html")

	// ---- Заголовки (только для HTML — иначе ложные срабатывания на JSON API) ----
	const hcomp = "HTTP security headers"
	if isHTML {
		csp := resp.Header.Get("Content-Security-Policy")
		if csp == "" {
			add(model.Finding{
				Component: hcomp, Title: "Отсутствует заголовок Content-Security-Policy",
				Description: "HTML-ответ не содержит политики Content-Security-Policy, которая ограничивает источники скриптов и снижает ущерб от XSS. Политика, заданная через <meta>, не анализировалась (тело ответа не разбирается).",
				Status:      model.StatusConfirmed, Severity: model.SeverityLow,
				SeverityRationale: "Эшелонированная защита от XSS; отсутствие CSP само по себе не уязвимость, но усиливает последствия XSS. CVSS не присваивается (нет CVE).",
				Evidence:          mkEv("Content-Type: " + ct + "; заголовок Content-Security-Policy в ответе отсутствует"),
				Recommendation:    "Добавить Content-Security-Policy (например, default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self') и вводить её сначала в режиме Report-Only.",
			})
		} else if weak, dir := cspAllowsUnsafe(csp); weak {
			add(model.Finding{
				Component: hcomp, Title: "Ослабленная политика Content-Security-Policy",
				Description: "В директиве " + dir + " одновременно разрешены 'unsafe-inline' и 'unsafe-eval' и нет nonce/hash/'strict-dynamic': политика практически не защищает от внедрения скриптов.",
				Status:      model.StatusConfirmed, Severity: model.SeverityLow,
				SeverityRationale: "Политика присутствует, но не ограничивает выполнение встроенных скриптов и eval. CVSS не присваивается (нет CVE).",
				Evidence:          mkEv("Content-Security-Policy: " + csp),
				Recommendation:    "Убрать 'unsafe-inline' и 'unsafe-eval' из script-src, использовать nonce или hash для необходимых встроенных скриптов.",
			})
		}
		rp := strings.TrimSpace(resp.Header.Get("Referrer-Policy"))
		switch {
		case rp == "":
			add(model.Finding{
				Component: hcomp, Title: "Отсутствует заголовок Referrer-Policy",
				Description: "Заголовок не задан: браузер применяет политику по умолчанию, и полный URL страницы может передаваться на сторонние ресурсы.",
				Status:      model.StatusConfirmed, Severity: model.SeverityInfo,
				SeverityRationale: "Информационное замечание по hardening; влияние зависит от содержимого URL. CVSS не присваивается (нет CVE).",
				Evidence:          mkEv("Content-Type: " + ct + "; заголовок Referrer-Policy в ответе отсутствует"),
				Recommendation:    "Добавить Referrer-Policy: strict-origin-when-cross-origin (или no-referrer).",
			})
		case strings.EqualFold(rp, "unsafe-url"):
			add(model.Finding{
				Component: hcomp, Title: "Referrer-Policy: unsafe-url передаёт полный URL на сторонние ресурсы",
				Description: "Политика unsafe-url отправляет полный URL (с путём и параметрами) в заголовке Referer, в том числе при переходе с HTTPS на HTTP и на сторонние сайты.",
				Status:      model.StatusConfirmed, Severity: model.SeverityLow,
				SeverityRationale: "Возможна утечка токенов и идентификаторов из URL. CVSS не присваивается (нет CVE).",
				Evidence:          mkEv("Referrer-Policy: " + rp),
				Recommendation:    "Заменить значение на strict-origin-when-cross-origin или no-referrer.",
			})
		}
		if resp.Header.Get("Permissions-Policy") == "" {
			add(model.Finding{
				Component: hcomp, Title: "Отсутствует заголовок Permissions-Policy",
				Description: "Заголовок не задан: страница и встроенные фреймы могут использовать мощные возможности браузера (камера, геолокация и др.) без явных ограничений.",
				Status:      model.StatusConfirmed, Severity: model.SeverityInfo,
				SeverityRationale: "Информационное замечание по hardening. CVSS не присваивается (нет CVE).",
				Evidence:          mkEv("Content-Type: " + ct + "; заголовок Permissions-Policy в ответе отсутствует"),
				Recommendation:    "Добавить Permissions-Policy, отключив неиспользуемые возможности (например, camera=(), microphone=(), geolocation=()).",
			})
		}
	}
	if finalScheme == "https" {
		if hsts := resp.Header.Get("Strict-Transport-Security"); hsts != "" {
			if m := hstsMaxAgeRe.FindStringSubmatch(hsts); m != nil {
				if age, aerr := strconv.ParseInt(m[1], 10, 64); aerr == nil && age < hstsMinMaxAge {
					add(model.Finding{
						Component: hcomp, Title: "Слабый заголовок Strict-Transport-Security (малый max-age)",
						Description: fmt.Sprintf("HSTS задан, но max-age=%d с меньше рекомендуемого минимума %d с (180 дней): защита от понижения до HTTP действует слишком недолго.", age, hstsMinMaxAge),
						Status:      model.StatusConfirmed, Severity: model.SeverityLow,
						SeverityRationale: "Защита есть, но краткосрочна. CVSS не присваивается (нет CVE).",
						Evidence:          mkEv("Strict-Transport-Security: " + hsts),
						Recommendation:    "Установить max-age не менее 15552000, лучше 31536000, и включить includeSubDomains после проверки поддоменов.",
					})
				}
			}
		}
	}

	// ---- Cookies ----
	for _, h := range resp.Header.Values("Set-Cookie") {
		ck, ok := parseSetCookie(h)
		if !ok {
			continue
		}
		ccomp := "Cookie " + ck.name
		sess := sessionLikeName(ck.name)
		if !ck.httpOnly {
			sev := model.SeverityLow
			why := "Cookie не похожа на сессионную, поэтому критичность понижена."
			if sess {
				sev, why = model.SeverityMedium, "Имя cookie указывает на сессионный/аутентификационный токен."
			}
			add(model.Finding{
				Component: ccomp, Title: "У cookie отсутствует флаг HttpOnly",
				Description: "Cookie доступна скриптам на странице (document.cookie); при XSS её значение может быть похищено.",
				Status:      model.StatusConfirmed, Severity: sev,
				SeverityRationale: why + " CVSS не присваивается (нет CVE).",
				Evidence:          mkEv("Set-Cookie: " + ck.redacted),
				Recommendation:    "Установить флаг HttpOnly для всех cookie, не читаемых клиентским кодом.",
			})
		}
		if finalScheme == "https" && !ck.secure {
			add(model.Finding{
				Component: ccomp, Title: "У cookie на HTTPS отсутствует флаг Secure",
				Description: "Cookie установлена по HTTPS без флага Secure и может быть отправлена браузером по незашифрованному HTTP.",
				Status:      model.StatusConfirmed, Severity: model.SeverityMedium,
				SeverityRationale: "Возможен перехват cookie при обращении по HTTP в недоверенной сети. CVSS не присваивается (нет CVE).",
				Evidence:          mkEv("Set-Cookie: " + ck.redacted),
				Recommendation:    "Установить флаг Secure для всех cookie, выдаваемых по HTTPS.",
			})
		}
		switch {
		case ck.sameSite == "":
			add(model.Finding{
				Component: ccomp, Title: "У cookie не задан атрибут SameSite",
				Description: "Атрибут SameSite не указан: поведение зависит от браузера, возможны межсайтовые запросы с cookie (CSRF).",
				Status:      model.StatusConfirmed, Severity: model.SeverityLow,
				SeverityRationale: "Современные браузеры по умолчанию применяют Lax, поэтому риск ограничен. CVSS не присваивается (нет CVE).",
				Evidence:          mkEv("Set-Cookie: " + ck.redacted),
				Recommendation:    "Задать SameSite=Lax (или Strict) для сессионных cookie; None — только вместе с Secure и при реальной необходимости.",
			})
		case ck.sameSite == "none" && !ck.secure:
			add(model.Finding{
				Component: ccomp, Title: "Cookie с SameSite=None без флага Secure",
				Description: "SameSite=None без Secure отклоняется современными браузерами и означает ошибочную конфигурацию; при поддержке — передача cookie на сторонние сайты по незащищённому каналу.",
				Status:      model.StatusConfirmed, Severity: model.SeverityMedium,
				SeverityRationale: "Межсайтовая передача cookie без защиты канала. CVSS не присваивается (нет CVE).",
				Evidence:          mkEv("Set-Cookie: " + ck.redacted),
				Recommendation:    "Добавить флаг Secure либо заменить SameSite=None на Lax/Strict.",
			})
		}
	}

	finalURL := final.String()

	// ---- CORS: один GET с произвольным Origin ----
	if cr, cerr := do(newClient(insecure, false), http.MethodGet, finalURL, map[string]string{"Origin": corsProbeOrigin}); cerr != nil {
		if ctx.Err() == nil {
			lim("CORS-проверка не выполнена: " + cerr.Error())
		}
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(cr.Body, 16*1024))
		cr.Body.Close()
		if cr.StatusCode >= 400 {
			lim(fmt.Sprintf("CORS-проба вернула статус %d, заголовки не оценивались", cr.StatusCode))
			goto corsDone
		}
		acao := strings.TrimSpace(cr.Header.Get("Access-Control-Allow-Origin"))
		acac := strings.EqualFold(strings.TrimSpace(cr.Header.Get("Access-Control-Allow-Credentials")), "true")
		ev := fmt.Sprintf("GET %s с заголовком Origin: %s -> HTTP %d; Access-Control-Allow-Origin: %s; Access-Control-Allow-Credentials: %s",
			finalURL, corsProbeOrigin, cr.StatusCode, acao, cr.Header.Get("Access-Control-Allow-Credentials"))
		switch {
		case acao == corsProbeOrigin && acac:
			add(model.Finding{
				Component: "CORS", Title: "CORS: сервер принял тестовый сторонний Origin вместе с Access-Control-Allow-Credentials: true",
				Description: "Сервер принял тестовый сторонний Origin https://audit-cors-check.invalid: вернул его в Access-Control-Allow-Origin вместе с Access-Control-Allow-Credentials: true (один запрос на проверяемый URL). Браузер в такой конфигурации разрешает странице с этого Origin читать ответ эндпоинта с cookies пользователя. Фактический риск зависит от наличия чувствительных данных и аутентификации на этом эндпоинте.",
				Status:      model.StatusConfirmed, Severity: model.SeverityHigh,
				SeverityRationale: "Наблюдение подтверждено ответом сервера на тестовый Origin. Высокая критичность выставлена для случая, когда эндпоинт отдаёт данные аутентифицированного пользователя; при публичных данных без аутентификации риск ниже. Эксплуатация не выполнялась. CVSS не присваивается (нет CVE).",
				Evidence:          ev,
				Recommendation:    "Использовать белый список доверенных Origin; не отражать произвольный Origin; не разрешать credentials для недоверенных источников.",
			})
		case acao == "*" && acac:
			add(model.Finding{
				Component: "CORS", Title: "Некорректная конфигурация CORS: Access-Control-Allow-Origin: * вместе с Allow-Credentials: true",
				Description: "На запрос с тестовым сторонним Origin https://audit-cors-check.invalid сервер вернул Access-Control-Allow-Origin: * вместе с Access-Control-Allow-Credentials: true. Это сочетание запрещено спецификацией и указывает на ошибку конфигурации. Фактический риск зависит от наличия чувствительных данных и аутентификации на этом эндпоинте.",
				Status:      model.StatusConfirmed, Severity: model.SeverityMedium,
				SeverityRationale: "Современные браузеры блокируют такое сочетание, но конфигурация ошибочна и может быть небезопасной в других клиентах. CVSS не присваивается (нет CVE).",
				Evidence:          ev,
				Recommendation:    "Убрать Access-Control-Allow-Credentials или заменить * на конкретный белый список Origin.",
			})
		case acao == corsProbeOrigin:
			add(model.Finding{
				Component: "CORS", Title: "CORS: сервер принял тестовый сторонний Origin (без credentials)",
				Description: "Сервер вернул тестовый сторонний Origin https://audit-cors-check.invalid в Access-Control-Allow-Origin без Access-Control-Allow-Credentials. Это может быть намеренно публичный API; фактический риск зависит от наличия чувствительных данных на этом эндпоинте, нужна ручная проверка.",
				Status:      model.StatusPotential, Severity: model.SeverityLow,
				SeverityRationale: "Отражение Origin без credentials обычно ограничено публичными данными; нужен анализ содержимого. CVSS не присваивается (нет CVE).",
				Evidence:          ev,
				Recommendation:    "Если API не публичный — ограничить Access-Control-Allow-Origin белым списком Origin.",
			})
		}
	}

corsDone:
	// ---- OPTIONS: разрешённые методы (реальных PUT/DELETE не отправляем) ----
	if or, oerr := do(newClient(insecure, false), http.MethodOptions, finalURL, nil); oerr != nil {
		if ctx.Err() == nil {
			lim("проверка OPTIONS не выполнена: " + oerr.Error())
		}
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(or.Body, 16*1024))
		or.Body.Close()
		if or.StatusCode < 400 {
			allow := strings.Join(append(or.Header.Values("Allow"), or.Header.Values("Public")...), ",")
			methods := map[string]bool{}
			for _, m := range strings.Split(allow, ",") {
				if m = strings.ToUpper(strings.TrimSpace(m)); m != "" {
					methods[m] = true
				}
			}
			var danger []string
			for _, m := range []string{"PUT", "DELETE", "CONNECT", "PROPFIND"} {
				if methods[m] {
					danger = append(danger, m)
				}
			}
			if len(danger) > 0 {
				add(model.Finding{
					Component: "HTTP methods", Title: "Сервер заявляет потенциально небезопасные HTTP-методы",
					Description: "В ответе на OPTIONS перечислены методы, изменяющие данные или проксирующие соединения: " + strings.Join(danger, ", ") + ". Реальная возможность записи/удаления не проверялась (запросы PUT/DELETE не отправлялись) и зависит от прав и маршрутизации.",
					Status:      model.StatusPotential, Severity: model.SeverityLow,
					SeverityRationale: "Заявленный метод не означает фактическую возможность его использования; требуется ручная проверка. CVSS не присваивается (нет CVE).",
					Evidence:          fmt.Sprintf("OPTIONS %s -> HTTP %d; Allow/Public: %s", finalURL, or.StatusCode, allow),
					Recommendation:    "Отключить неиспользуемые методы на веб-сервере/прокси (nginx — limit_except; IIS — Request Filtering → HTTP Verbs; приложение — явный белый список).",
				})
			}
		}
	}

	// ---- TRACE: один запрос с маркером; находка только при подтверждённом эхо ----
	if tr, terr := do(newClient(insecure, false), "TRACE", finalURL, map[string]string{traceProbeHeader: "1"}); terr != nil {
		if ctx.Err() == nil {
			lim("проверка TRACE не выполнена: " + terr.Error())
		}
	} else {
		body, _ := io.ReadAll(io.LimitReader(tr.Body, 16*1024))
		tr.Body.Close()
		if tr.StatusCode == http.StatusOK && strings.Contains(strings.ToLower(string(body)), strings.ToLower(traceProbeHeader)) {
			add(model.Finding{
				Component: "HTTP methods", Title: "Включён небезопасный HTTP-метод TRACE (Cross-Site Tracing)",
				Description: "Сервер отвечает на TRACE кодом 200 и возвращает тело запроса, включая переданный заголовок. Это допускает атаки Cross-Site Tracing и утечку заголовков (cookies, Authorization) через XSS.",
				Status:      model.StatusConfirmed, Severity: model.SeverityMedium,
				SeverityRationale: "Подтверждено эхо тестового заголовка в ответе TRACE; эксплуатация требует XSS или уязвимого клиента. CVSS не присваивается (нет CVE).",
				Evidence:          fmt.Sprintf("TRACE %s с заголовком %s: 1 -> HTTP 200; в теле ответа присутствует отражённый заголовок %s", finalURL, traceProbeHeader, traceProbeHeader),
				Recommendation:    "Отключить TRACE: nginx — по умолчанию не поддерживается/limit_except; Apache — TraceEnable off; IIS — Request Filtering, запретить verb TRACE.",
			})
		}
	}
	return res
}

// cspAllowsUnsafe: в script-src (или, если его нет, в default-src) одновременно 'unsafe-inline' и
// 'unsafe-eval' без nonce/hash/'strict-dynamic' (они нейтрализуют unsafe-inline в браузерах).
func cspAllowsUnsafe(csp string) (bool, string) {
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
	name := "script-src"
	src, ok := dirs[name]
	if !ok {
		name = "default-src"
		if src, ok = dirs[name]; !ok {
			return false, ""
		}
	}
	var inline, eval, neutral bool
	for _, tok := range src {
		switch {
		case tok == "'unsafe-inline'":
			inline = true
		case tok == "'unsafe-eval'":
			eval = true
		case tok == "'strict-dynamic'" || strings.HasPrefix(tok, "'nonce-") || strings.HasPrefix(tok, "'sha256-") || strings.HasPrefix(tok, "'sha384-") || strings.HasPrefix(tok, "'sha512-"):
			neutral = true
		}
	}
	return inline && eval && !neutral, name
}

type setCookie struct {
	name     string
	httpOnly bool
	secure   bool
	sameSite string // нижний регистр; "" — не задан
	redacted string // значение скрыто
}

// safeCookieAttrs — стандартные атрибуты Set-Cookie, которые выводятся в Evidence дословно.
var safeCookieAttrs = map[string]bool{"path": true, "domain": true, "max-age": true, "expires": true, "secure": true, "httponly": true, "samesite": true, "partitioned": true}

// parseSetCookie разбирает заголовок Set-Cookie; значение cookie маскируется. Удаляющие cookie (пустое значение) пропускаются.
func parseSetCookie(h string) (setCookie, bool) {
	parts := strings.Split(h, ";")
	nv := strings.TrimSpace(parts[0])
	name, val, ok := strings.Cut(nv, "=")
	name = strings.TrimSpace(name)
	if !ok || name == "" || strings.TrimSpace(val) == "" {
		return setCookie{}, false
	}
	c := setCookie{name: name}
	red := name + "=<redacted>"
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		k, v, _ := strings.Cut(p, "=")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "httponly":
			c.httpOnly = true
		case "secure":
			c.secure = true
		case "samesite":
			c.sameSite = strings.ToLower(strings.TrimSpace(v))
			if c.sameSite == "" {
				c.sameSite = "default"
			}
		}
		if safeCookieAttrs[strings.ToLower(strings.TrimSpace(k))] {
			red += "; " + p
		} else {
			red += "; <redacted-attr>" // нестандартный атрибут: ни имя, ни значение в отчёт не попадают
		}
	}
	c.redacted = red
	return c, true
}

func sessionLikeName(name string) bool {
	n := strings.ToLower(name)
	for _, s := range []string{"session", "token", "auth", "jwt", "aspnet", "csrftoken"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	for _, seg := range strings.FieldsFunc(n, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) {
		if seg == "sid" || seg == "sessid" || seg == "phpsessid" {
			return true
		}
	}
	return n == "sid"
}
