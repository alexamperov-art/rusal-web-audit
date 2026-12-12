package checks

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/scope"
)

// HTTPBaseline — базовый безопасный модуль: один GET (плюс редиректы в пределах хоста),
// заголовки раскрытия версий и отсутствие ключевых security headers.
type HTTPBaseline struct{}

const httpBaselineName = "http_baseline"

func (HTTPBaseline) Name() string { return httpBaselineName }

var productVersionRe = regexp.MustCompile("([A-Za-z][A-Za-z0-9._-]*)/([0-9][0-9A-Za-z._-]*)")

const maxRedirects = 5

// maxBaselineBody — сколько байт тела главной страницы читается для пассивного извлечения версий.
const maxBaselineBody = 512 * 1024

// Run выполняет проверку. Только GET; тело ответа читается ограниченно (maxBaselineBody) и разбирается
// пассивно: meta generator, script/link библиотек из белого списка, подпись стандартной страницы ошибки.
func (HTTPBaseline) Run(ctx context.Context, target model.Target, cfg Config) (res model.CheckResult) {
	start := time.Now()
	res = model.CheckResult{Module: httpBaselineName, Status: model.CheckOK, Findings: []model.Finding{}, Services: []model.ServiceInfo{}}
	bo := &backoffTracker{}
	defer func() { bo.apply(&res); res.DurationMs = time.Since(start).Milliseconds() }()

	if _, err := url.Parse(target.NormalizedURL); err != nil {
		res.Status, res.Error = model.CheckError, "некорректный URL цели: "+err.Error()
		return res
	}

	var blockedRedirect string
	var redirectLimit bool
	newClient := func(insecure bool) *http.Client {
		tr := &http.Transport{
			Proxy:                 nil, // всегда напрямую, без системных прокси
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   cfg.Timeout,
			ResponseHeaderTimeout: cfg.Timeout,
			TLSClientConfig:       &tls.Config{RootCAs: cfg.RootCAs, InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS10}, // #nosec G402 — только для чтения заголовков после отказа проверки сертификата
		}
		return &http.Client{
			Transport: tr,
			Timeout:   cfg.Timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if !scope.AllowRedirect(target, req.URL) {
					blockedRedirect = req.URL.String()
					return http.ErrUseLastResponse
				}
				if len(via) >= maxRedirects {
					redirectLimit = true
					return http.ErrUseLastResponse
				}
				// редиректы тоже подчиняются rate limit
				return cfg.Wait(req.Context())
			},
		}
	}

	doGet := func(client *http.Client) (*http.Response, error) {
		if err := cfg.Wait(ctx); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.NormalizedURL, nil)
		if err != nil {
			return nil, err
		}
		ua := cfg.UserAgent
		if ua == "" {
			ua = "rusal-web-audit/0.1 (safe scan)"
		}
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		resp, err := client.Do(req)
		bo.note429(cfg, resp)
		return resp, err
	}

	resp, err := doGet(newClient(false))
	insecureRetry := false
	if err != nil && target.Scheme == "https" && isCertError(err) {
		insecureRetry = true
		resp, err = doGet(newClient(true))
	}
	if err != nil {
		if pausedOut(&res, err) {
			return res
		}
		res.Status = model.CheckError
		res.Error = "цель недоступна: " + err.Error()
		return res
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBaselineBody))

	if insecureRetry {
		res.Status = model.CheckPartial
		res.Limitation = "сертификат не прошёл проверку, заголовки получены с отключённой проверкой; подробная проверка сертификата и протокола выполняется модулем tls_audit"
	}
	if blockedRedirect != "" {
		res.Status = model.CheckPartial
		res.Limitation = joinLim(res.Limitation, "редирект на "+blockedRedirect+" не выполнен — вне scope (хост, порт из AllowedPorts или путь цели не совпадают)")
	}
	if redirectLimit {
		res.Status = model.CheckPartial
		res.Limitation = joinLim(res.Limitation, fmt.Sprintf("превышен лимит редиректов (%d)", maxRedirects))
	}

	final := resp.Request.URL
	finalScheme := strings.ToLower(final.Scheme)
	// Порт итогового URL (после редиректов).
	finalPort := target.TargetPort
	if p := final.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			finalPort = n
		}
	} else if finalScheme == "https" {
		finalPort = 443
	} else if finalScheme == "http" {
		finalPort = 80
	}
	observed := time.Now().UTC()
	mkEv := func(extra string) string {
		return fmt.Sprintf("GET %s -> HTTP %d. %s", final.String(), resp.StatusCode, extra)
	}
	add := func(f model.Finding) {
		f.TargetURL = target.NormalizedURL
		f.Module = httpBaselineName
		f.ObservedAt = observed
		f.Port = finalPort
		f.ID = model.MakeFindingID("HB", f)
		res.Findings = append(res.Findings, f)
	}

	// --- Заголовки раскрытия ---
	serverHdr := resp.Header.Get("Server")
	disclose := func(header, value string) {
		if value == "" {
			return
		}
		comp, ver := "", ""
		if header == "X-AspNet-Version" || header == "X-AspNetMvc-Version" {
			comp, ver = strings.TrimSuffix(header, "-Version"), strings.TrimSpace(value)
			comp = strings.TrimPrefix(comp, "X-")
		} else if m := productVersionRe.FindStringSubmatch(value); m != nil {
			comp, ver = m[1], m[2]
		}
		if ver != "" {
			add(model.Finding{
				Component: comp, Version: ver,
				Title:             "Раскрытие версии ПО в заголовке " + header,
				Description:       "Сервер сообщает точное название и версию компонента, что упрощает подбор известных уязвимостей. Сама по себе версия не означает наличие CVE — сопоставление выполняется отдельным модулем.",
				Status:            model.StatusConfirmed,
				Severity:          model.SeverityLow,
				SeverityRationale: "Информационная утечка о версии ПО; прямого воздействия нет, CVSS не присваивается (нет CVE).",
				Evidence:          mkEv(header + ": " + value),
				Recommendation:    "Скрыть версию: nginx — server_tokens off; IIS — удалить X-Powered-By/X-AspNet-Version (enableVersionHeader=false, customHeaders); Apache — ServerTokens Prod; приложение — отключить заголовок фреймворка.",
			})
			return
		}
		first := strings.Fields(value)
		name := value
		if len(first) > 0 {
			name = first[0]
		}
		add(model.Finding{
			Component:         name,
			Title:             "Заголовок " + header + " раскрывает тип сервера/платформы",
			Description:       "Заголовок присутствует, версия не указана. Тип платформы помогает атакующему сузить круг проверок.",
			Status:            model.StatusInfo,
			Severity:          model.SeverityInfo,
			SeverityRationale: "Только тип ПО без версии; информационное наблюдение.",
			Evidence:          mkEv(header + ": " + value),
			Recommendation:    "При возможности убрать или обобщить значение заголовка.",
		})
	}
	disclose("Server", serverHdr)
	disclose("X-Powered-By", resp.Header.Get("X-Powered-By"))
	disclose("X-AspNet-Version", resp.Header.Get("X-AspNet-Version"))
	disclose("X-AspNetMvc-Version", resp.Header.Get("X-AspNetMvc-Version"))

	// --- Пассивные компоненты: дополнительные заголовки, HTML главной страницы, страница ошибки ---
	var comps []detected
	for _, d := range headerComponents(resp.Header) {
		comps = append(comps, d)
		if d.Header == "" {
			continue // X-AspNet-Version / X-AspNetMvc-Version уже описаны находкой выше
		}
		add(model.Finding{
			Component: d.Product, Version: d.Version,
			Title:             "Раскрытие версии ПО в заголовке " + d.Header,
			Description:       "Ответ сообщает название и версию компонента, что упрощает подбор известных уязвимостей. Сама по себе версия не означает наличие CVE — сопоставление выполняется отдельным модулем.",
			Status:            model.StatusConfirmed,
			Severity:          model.SeverityLow,
			SeverityRationale: "Информационная утечка о версии ПО; прямого воздействия нет, CVSS не присваивается (нет CVE).",
			Evidence:          mkEv(d.Header + ": " + resp.Header.Get(d.Header)),
			Recommendation:    "Убрать или обобщить заголовок " + d.Header + " на сервере/прокси (например, proxy_hide_header / Header unset / настройка приложения).",
		})
	}
	if isHTMLResponse(resp.Header.Get("Content-Type"), body) {
		comps = append(comps, htmlComponents(body)...)
	}
	comps = append(comps, errorPageComponents(resp.StatusCode, body)...)
	for _, d := range comps {
		res.Components = append(res.Components, d.component(finalPort))
	}

	// --- Security headers ---
	isRedirect := resp.StatusCode >= 300 && resp.StatusCode < 400
	if isRedirect {
		res.Status = model.CheckPartial
		res.Limitation = joinLim(res.Limitation, fmt.Sprintf("итоговый ответ — редирект HTTP %d, проверка security headers не выполнялась", resp.StatusCode))
	} else if resp.StatusCode >= 400 {
		res.Status = model.CheckPartial
		res.Limitation = joinLim(res.Limitation, fmt.Sprintf("Ответ HTTP %d: проверка заголовков безопасности пропущена во избежание ложных срабатываний", resp.StatusCode))
	} else {
		comp := "HTTP security headers"
		if resp.Header.Get("X-Content-Type-Options") == "" {
			add(model.Finding{
				Component:         comp,
				Title:             "Отсутствует заголовок X-Content-Type-Options",
				Description:       "Без X-Content-Type-Options: nosniff браузер может определять тип содержимого самостоятельно (MIME sniffing).",
				Status:            model.StatusConfirmed,
				Severity:          model.SeverityLow,
				SeverityRationale: "Ослабляет защиту от XSS через подмену типа содержимого; эксплуатация требует дополнительных условий. CVSS не присваивается (нет CVE).",
				Evidence:          mkEv("заголовок X-Content-Type-Options в ответе отсутствует"),
				Recommendation:    "Добавить заголовок X-Content-Type-Options: nosniff для всех ответов.",
			})
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		csp := strings.ToLower(resp.Header.Get("Content-Security-Policy"))
		if strings.Contains(ct, "text/html") && resp.Header.Get("X-Frame-Options") == "" && !strings.Contains(csp, "frame-ancestors") {
			add(model.Finding{
				Component:         comp,
				Title:             "Отсутствует защита от встраивания страницы во фрейм (X-Frame-Options / CSP frame-ancestors)",
				Description:       "HTML-страница может быть встроена на чужой сайт, что допускает атаки типа clickjacking.",
				Status:            model.StatusConfirmed,
				Severity:          model.SeverityLow,
				SeverityRationale: "Требует действий пользователя и наличия чувствительных действий на странице. CVSS не присваивается (нет CVE).",
				Evidence:          mkEv("Content-Type: " + resp.Header.Get("Content-Type") + "; X-Frame-Options и CSP frame-ancestors отсутствуют"),
				Recommendation:    "Добавить X-Frame-Options: DENY (или SAMEORIGIN) либо Content-Security-Policy: frame-ancestors 'self'.",
			})
		}
		if finalScheme == "https" && resp.Header.Get("Strict-Transport-Security") == "" {
			add(model.Finding{
				Component:         comp,
				Title:             "Отсутствует заголовок Strict-Transport-Security (HSTS)",
				Description:       "Сервис доступен по HTTPS, но не требует от браузера всегда использовать HTTPS; возможны атаки понижения защиты (SSL stripping).",
				Status:            model.StatusConfirmed,
				Severity:          model.SeverityMedium,
				SeverityRationale: "Снижает защиту трафика при первом обращении/в недоверенной сети. CVSS не присваивается (нет CVE).",
				Evidence:          mkEv("заголовок Strict-Transport-Security в HTTPS-ответе отсутствует"),
				Recommendation:    "Добавить Strict-Transport-Security: max-age=31536000; includeSubDomains (после проверки, что все поддомены работают по HTTPS).",
			})
		}
	}

	// --- Служба ---
	svc := model.ServiceInfo{Port: finalPort, Protocol: "tcp", Service: finalScheme, Version: "unknown", State: "open"}
	if serverHdr != "" {
		if m := productVersionRe.FindStringSubmatch(serverHdr); m != nil {
			svc.Version = m[1] + "/" + m[2]
		}
		svc.Basis = "HTTP-заголовок Server: " + serverHdr
	} else {
		svc.Basis = fmt.Sprintf("получен HTTP-ответ (статус %d)", resp.StatusCode)
	}
	res.Services = append(res.Services, svc)
	return res
}

func joinLim(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

func isCertError(err error) bool {
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var he x509.HostnameError
	var cv *tls.CertificateVerificationError
	return errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &he) || errors.As(err, &cv)
}
