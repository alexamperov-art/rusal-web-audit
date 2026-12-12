package checks

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"rusal-web-audit/internal/model"
)

// AuthAudit — пассивная проверка механизмов аутентификации (раздел 3.3 кейса): заголовки
// WWW-Authenticate (Basic, NTLM/Negotiate) и HTML-формы с полем пароля. Один GET, без подбора
// паролей, без отправки учётных данных и без активного обмена NTLM Type 1.
type AuthAudit struct{}

const authAuditName = "auth_audit"

func (AuthAudit) Name() string { return authAuditName }

const authMaxBody = 256 * 1024

var (
	quotedRe   = regexp.MustCompile("\"(?:[^\"\\\\]|\\\\.)*\"")
	authSchRe  = regexp.MustCompile("(?i)(?:^|,)\\s*(basic|ntlm|negotiate)(?:\\s|,|$)")
	tagAttrRe  = regexp.MustCompile("([a-zA-Z_:][-a-zA-Z0-9_:.]*)\\s*=\\s*(\"[^\"]*\"|'[^']*'|[^\\s\"'>]+)")
	htmlTagEnd = ">"
)

// authSchemes возвращает найденные схемы (basic, ntlm, negotiate) из значений WWW-Authenticate.
// Содержимое кавычек (realm="...") исключается, чтобы слово в realm не считалось схемой.
func authSchemes(values []string) map[string]bool {
	out := map[string]bool{}
	for _, v := range values {
		v = quotedRe.ReplaceAllString(v, "\"\"")
		for _, m := range authSchRe.FindAllStringSubmatch(v, -1) {
			out[strings.ToLower(m[1])] = true
		}
	}
	return out
}

// parseTagAttrs разбирает атрибуты одного HTML-тега (имена — в нижнем регистре).
func parseTagAttrs(tag string) map[string]string {
	attrs := map[string]string{}
	for _, m := range tagAttrRe.FindAllStringSubmatch(tag, -1) {
		v := m[2]
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
			v = v[1 : len(v)-1]
		}
		k := strings.ToLower(m[1])
		if _, dup := attrs[k]; !dup {
			attrs[k] = strings.TrimSpace(v)
		}
	}
	return attrs
}

// passwordForms возвращает значения action всех форм, внутри которых есть <input type="password">.
// hasAction=false — атрибут action отсутствует.
type pwForm struct {
	action    string
	hasAction bool
}

// stripInert заменяет пробелами содержимое неактивных фрагментов HTML: комментариев <!-- -->, <script>, <style>,
// <template> и <textarea> (длина строки сохраняется). Формы внутри них не отображаются пользователю и не отправляются —
// принимать их за форму входа было бы ложным срабатыванием.
func stripInert(body string) string {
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
		for _, tag := range []string{"script", "style", "template", "textarea"} {
			if !strings.HasPrefix(rest[1:], tag) {
				continue
			}
			bi := 1 + len(tag)
			if bi < len(rest) {
				if c := rest[bi]; c != ' ' && c != '>' && c != '\t' && c != '\n' && c != '\r' && c != '/' {
					continue
				}
			}
			closeIdx := strings.Index(rest, "</"+tag)
			if closeIdx < 0 {
				blank(start, len(b))
				return string(b)
			}
			gt := strings.IndexByte(rest[closeIdx:], '>')
			endAbs := start + closeIdx + len(tag) + 2
			if gt >= 0 {
				endAbs = start + closeIdx + gt + 1
			}
			blank(start, endAbs)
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

func passwordForms(body string) []pwForm {
	body = stripInert(body)
	low := strings.ToLower(body)
	var out []pwForm
	pos := 0
	for {
		i := strings.Index(low[pos:], "<form")
		if i < 0 {
			break
		}
		start := pos + i
		// граница тега: следующий символ после "<form" должен быть пробелом, ">" или "/"
		if start+5 < len(low) {
			if c := low[start+5]; c != ' ' && c != '>' && c != '\t' && c != '\n' && c != '\r' && c != '/' {
				pos = start + 5
				continue
			}
		}
		tagEnd := strings.Index(low[start:], htmlTagEnd)
		if tagEnd < 0 {
			break
		}
		formTag := body[start : start+tagEnd]
		end := strings.Index(low[start:], "</form")
		if next := strings.Index(low[start+5:], "<form"); next >= 0 && (end < 0 || start+5+next < start+end) {
			end = 5 + next
		}
		if end < 0 {
			end = len(low) - start
		}
		segLow := low[start : start+end]
		seg := body[start : start+end]
		hasPw := false
		off := 0
		for {
			j := strings.Index(segLow[off:], "<input")
			if j < 0 {
				break
			}
			is := off + j
			ie := strings.Index(segLow[is:], ">")
			if ie < 0 {
				ie = len(segLow) - is
			}
			if strings.EqualFold(parseTagAttrs(seg[is+6 : is+ie])["type"], "password") {
				hasPw = true
				break
			}
			off = is + 6
		}
		if hasPw {
			attrs := parseTagAttrs(formTag[5:])
			a, ok := attrs["action"]
			out = append(out, pwForm{action: a, hasAction: ok})
		}
		pos = start + 5
	}
	return out
}

// Run выполняет один GET и пассивный анализ.
func (AuthAudit) Run(ctx context.Context, target model.Target, cfg Config) (res model.CheckResult) {
	start := time.Now()
	res = model.CheckResult{Module: authAuditName, Status: model.CheckOK, Findings: []model.Finding{}, Services: []model.ServiceInfo{}}
	bo := &backoffTracker{}
	defer func() { bo.apply(&res); res.DurationMs = time.Since(start).Milliseconds() }()
	lim := func(s string, partial bool) {
		res.Limitation = joinLim(res.Limitation, s)
		if partial && res.Status == model.CheckOK {
			res.Status = model.CheckPartial
		}
	}

	f := &scopedFetcher{target: target, cfg: cfg, follow: true, bo: bo}
	resp, body, err := f.get(ctx, target.NormalizedURL, authMaxBody)
	if err != nil {
		res.Status, res.Error = model.CheckError, "цель недоступна: "+err.Error()
		return res
	}
	if f.certFallback {
		lim("сертификат не прошёл проверку, ответ получен с отключённой проверкой; проблему сертификата фиксирует модуль tls_audit", true)
	}
	if f.blockedRedirect != "" {
		lim("редирект на "+f.blockedRedirect+" не выполнен — вне scope (хост, порт из AllowedPorts или путь цели не совпадают)", true)
	}
	if f.redirectLimit {
		lim(fmt.Sprintf("превышен лимит редиректов (%d)", maxRedirects), true)
	}

	final := resp.Request.URL
	finalScheme := strings.ToLower(final.Scheme)
	finalPort := urlPort(finalScheme, final.Port(), target.TargetPort)
	observed := time.Now().UTC()
	add := func(fd model.Finding) {
		fd.TargetURL = target.NormalizedURL
		fd.Module = authAuditName
		fd.Port = finalPort
		fd.ObservedAt = observed
		fd.CVSSv31 = nil
		fd.ID = model.MakeFindingID("AUTH", fd)
		res.Findings = append(res.Findings, fd)
	}
	wa := resp.Header.Values("WWW-Authenticate")
	ev := fmt.Sprintf("GET %s -> HTTP %d; WWW-Authenticate: %s", final.String(), resp.StatusCode, strings.Join(wa, " | "))
	sch := authSchemes(wa)
	if sch["basic"] {
		if finalScheme == "http" {
			add(model.Finding{
				Component: "HTTP-аутентификация", Title: "Базовая HTTP-аутентификация (Basic) поверх незашифрованного HTTP",
				Description: "Сервер запрашивает Basic-аутентификацию по HTTP без TLS: логин и пароль передаются в каждом запросе в Base64 (без шифрования) и могут быть перехвачены в сети.",
				Status:      model.StatusConfirmed, Severity: model.SeverityHigh,
				SeverityRationale: "Подтверждено заголовком WWW-Authenticate на HTTP-ответе: учётные данные передаются открытым текстом. CVSS не присваивается (нет CVE).",
				Evidence:          ev,
				Recommendation:    "Перевести сервис на HTTPS (с редиректом и HSTS) или отключить Basic-аутентификацию в пользу более безопасного механизма.",
			})
		} else {
			add(model.Finding{
				Component: "HTTP-аутентификация", Title: "Обнаружена HTTP Basic-аутентификация",
				Description: "Сервер запрашивает Basic-аутентификацию по HTTPS. Канал защищён TLS; наблюдение информационное (нет защиты от подбора на уровне протокола, учётные данные отправляются в каждом запросе).",
				Status:      model.StatusConfirmed, Severity: model.SeverityInfo,
				SeverityRationale: "Информационное наблюдение: при TLS прямого раскрытия учётных данных нет. CVSS не присваивается (нет CVE).",
				Evidence:          ev,
				Recommendation:    "Убедиться в ограничении попыток входа и сложности паролей; при возможности использовать SSO/OIDC.",
			})
		}
	}
	if sch["ntlm"] || sch["negotiate"] {
		if finalScheme == "http" {
			add(model.Finding{
				Component: "HTTP-аутентификация", Title: "Windows/NTLM-аутентификация (NTLM/Negotiate) поверх незашифрованного HTTP",
				Description: "Сервер предлагает NTLM/Negotiate по HTTP без TLS: обмен аутентификацией и последующие данные не защищены каналом, возможны перехват и NTLM relay.",
				Status:      model.StatusConfirmed, Severity: model.SeverityMedium,
				SeverityRationale: "Подтверждено заголовком WWW-Authenticate на HTTP-ответе; пароль напрямую не передаётся, но канал не защищён. CVSS не присваивается (нет CVE).",
				Evidence:          ev,
				Recommendation:    "Публиковать сервис только по HTTPS; включить Extended Protection for Authentication (EPA) в IIS; по возможности предпочесть Kerberos.",
			})
		} else {
			add(model.Finding{
				Component: "HTTP-аутентификация", Title: "Обнаружена аутентификация NTLM/Negotiate",
				Description: "Сервер предлагает Windows-аутентификацию (NTLM/Negotiate) по HTTPS. Наблюдение информационное: указывает на интеграцию с Active Directory.",
				Status:      model.StatusConfirmed, Severity: model.SeverityInfo,
				SeverityRationale: "Информационное наблюдение. CVSS не присваивается (нет CVE).",
				Evidence:          ev,
				Recommendation:    "Включить Extended Protection for Authentication (EPA) и проверить, что сервис не опубликован наружу без необходимости.",
			})
		}
		lim("Активный обмен NTLM Type 1 для извлечения метаданных домена не выполнялся в рамках строго пассивного режима", false)
	}

	// ---- Формы входа (только 2xx + text/html) ----
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && strings.Contains(ct, "text/html") {
		var plainHTTP, mixed []string
		for _, fm := range passwordForms(string(body)) {
			act := strings.TrimSpace(fm.action)
			actLow := strings.ToLower(act)
			if strings.HasPrefix(actLow, "javascript:") {
				continue
			}
			shown := "action=\"" + act + "\""
			if !fm.hasAction {
				shown = "action отсутствует (отправка на текущий URL)"
			}
			effScheme := finalScheme
			if u, perr := url.Parse(act); perr == nil && u.Scheme != "" {
				effScheme = strings.ToLower(u.Scheme)
			}
			switch {
			case finalScheme == "http" && effScheme == "http":
				plainHTTP = append(plainHTTP, shown)
			case finalScheme == "https" && effScheme == "http":
				mixed = append(mixed, shown)
			}
		}
		if len(plainHTTP) > 0 {
			add(model.Finding{
				Component: "Форма входа", Title: "Форма ввода пароля передаётся по незашифрованному HTTP",
				Description: "Страница с полем пароля загружена по HTTP, и форма отправляется по HTTP: пароль передаётся открытым текстом и может быть перехвачен.",
				Status:      model.StatusConfirmed, Severity: model.SeverityHigh,
				SeverityRationale: "Подтверждено разбором HTML: поле type=\"password\" и отправка формы без TLS. CVSS не присваивается (нет CVE).",
				Evidence:          fmt.Sprintf("GET %s -> HTTP %d; формы с полем пароля: %s", final.String(), resp.StatusCode, strings.Join(plainHTTP, "; ")),
				Recommendation:    "Обслуживать страницу входа и обработчик формы только по HTTPS, настроить редирект HTTP→HTTPS и HSTS.",
			})
		}
		if len(mixed) > 0 {
			add(model.Finding{
				Component: "Форма входа", Title: "Форма ввода пароля на HTTPS-странице отправляет данные на незашифрованный HTTP",
				Description: "Страница загружена по HTTPS, но атрибут action формы с полем пароля указывает на http://: при отправке пароль уйдёт без шифрования.",
				Status:      model.StatusConfirmed, Severity: model.SeverityHigh,
				SeverityRationale: "Подтверждено разбором HTML: action формы с полем пароля использует схему http. CVSS не присваивается (нет CVE).",
				Evidence:          fmt.Sprintf("GET %s -> HTTP %d; формы с полем пароля: %s", final.String(), resp.StatusCode, strings.Join(mixed, "; ")),
				Recommendation:    "Исправить action формы на https:// (или относительный путь) и включить HSTS.",
			})
		}
	}
	return res
}
