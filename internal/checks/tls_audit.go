package checks

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/scope"
)

// TLSAudit — модуль проверки TLS (раздел 3.3 кейса): сертификат, устаревшие версии протокола,
// слабые шифры, доступность HTTPS и редирект HTTP→HTTPS. Только рукопожатия, без эксплуатации;
// все соединения — строго по target.AllowedPorts и с ожиданием лимитера (cfg.Wait).
type TLSAudit struct{}

const tlsAuditName = "tls_audit"

// httpsStdPort — стандартный порт HTTPS, на котором для http-цели проверяется доступность HTTPS и редирект
// (переменная подменяется только в тестах, потому что порт 443 в песочнице недоступен).
var httpsStdPort = 443

func (TLSAudit) Name() string { return tlsAuditName }

// tlsAuditRoots — корневые сертификаты для проверки цепочки; nil означает системное хранилище ОС.
// Переменная подменяется только в тестах.
var tlsAuditRoots *x509.CertPool

// roots — корни для проверки цепочки: cfg.RootCAs (системные + -ca-file), иначе тестовая переменная tlsAuditRoots, иначе системное хранилище.
func (a *tlsAuditor) roots() *x509.CertPool {
	if a.cfg.RootCAs != nil {
		return a.cfg.RootCAs
	}
	return tlsAuditRoots
}

// certExpirySoon — порог предупреждения об истечении сертификата.
const certExpirySoon = 30 * 24 * time.Hour

// dialFailure отличает ошибку установления TCP-соединения от ошибки TLS-рукопожатия.
type dialFailure struct{ err error }

func (e dialFailure) Error() string { return e.err.Error() }
func (e dialFailure) Unwrap() error { return e.err }

type tlsAuditor struct {
	target model.Target
	cfg    Config
	res    *model.CheckResult
	now    time.Time
	bo     *backoffTracker
}

func portAllowed(target model.Target, port int) bool {
	for _, p := range target.AllowedPorts {
		if p == port {
			return true
		}
	}
	return false
}

func (a *tlsAuditor) timeout() time.Duration {
	if a.cfg.Timeout > 0 {
		return a.cfg.Timeout
	}
	return 10 * time.Second
}

// limit фиксирует ограничение проверки и переводит модуль в partial.
func (a *tlsAuditor) limit(s string) {
	a.res.Limitation = joinLim(a.res.Limitation, s)
	if a.res.Status == model.CheckOK {
		a.res.Status = model.CheckPartial
	}
}

// note фиксирует осознанное ограничение scope: статус модуля не меняется.
func (a *tlsAuditor) note(s string) { a.res.Limitation = joinLim(a.res.Limitation, s) }

func (a *tlsAuditor) add(port int, f model.Finding) {
	f.TargetURL = a.target.NormalizedURL
	f.Module = tlsAuditName
	f.Port = port
	f.ObservedAt = a.now.UTC()
	f.CVSSv31 = nil
	f.ID = model.MakeFindingID("TLS", f)
	a.res.Findings = append(a.res.Findings, f)
}

// Run выполняет проверку. Для https-цели — аудит TLS на порту цели; для http-цели —
// факт HTTP без шифрования и (если 443 разрешён) доступность HTTPS и редирект.
func (TLSAudit) Run(ctx context.Context, target model.Target, cfg Config) (res model.CheckResult) {
	start := time.Now()
	res = model.CheckResult{Module: tlsAuditName, Status: model.CheckOK, Findings: []model.Finding{}, Services: []model.ServiceInfo{}}
	bo := &backoffTracker{}
	defer func() { bo.apply(&res); res.DurationMs = time.Since(start).Milliseconds() }()
	if target.Host == "" {
		res.Status, res.Error = model.CheckError, "у цели не задан хост"
		return res
	}
	a := &tlsAuditor{target: target, cfg: cfg, res: &res, now: time.Now(), bo: bo}
	switch strings.ToLower(target.Scheme) {
	case "https":
		if !portAllowed(target, target.TargetPort) {
			res.Status, res.Limitation = model.CheckSkipped, "порт цели не входит в AllowedPorts"
			return res
		}
		ok, derr := a.auditPort(ctx, target.TargetPort)
		var df dialFailure
		if !ok && errors.As(derr, &df) {
			res.Status, res.Error = model.CheckError, "цель недоступна: "+derr.Error()
		}
	case "http":
		a.auditHTTP(ctx)
	default:
		res.Status, res.Limitation = model.CheckSkipped, "схема цели не http/https"
	}
	return res
}

// handshake выполняет один TLS-handshake; minV/maxV = 0 — версии по умолчанию (TLS 1.0..1.3).
func (a *tlsAuditor) handshake(ctx context.Context, port int, minV, maxV uint16) (*tls.ConnectionState, error) {
	if err := a.cfg.Wait(ctx); err != nil {
		return nil, err
	}
	to := a.timeout()
	d := net.Dialer{Timeout: to}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.target.Host, strconv.Itoa(port)))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, dialFailure{err}
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if minV == 0 {
		minV = tls.VersionTLS10
	}
	// InsecureSkipVerify нужен, чтобы гарантированно получить сертификат и цепочку; проверка — вручную ниже.
	tc := tls.Client(conn, &tls.Config{RootCAs: a.roots(), ServerName: tlsServerName(a.target.Host), InsecureSkipVerify: true, MinVersion: minV, MaxVersion: maxV}) // #nosec G402
	_ = tc.SetDeadline(time.Now().Add(to))
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := tc.ConnectionState()
	return &st, nil
}

// auditPort проверяет TLS на порту: handshake, сертификат, TLS 1.0/1.1, шифр.
// Возвращает ok=true, если handshake удался; err — причина неудачи.
func (a *tlsAuditor) auditPort(ctx context.Context, port int) (bool, error) {
	st, err := a.handshake(ctx, port, 0, 0)
	if err != nil {
		var df dialFailure
		if errors.As(err, &df) {
			return false, err
		}
		if ctx.Err() != nil {
			a.limit("проверка TLS прервана: " + ctx.Err().Error())
			return false, err
		}
		a.limit(fmt.Sprintf("TLS handshake на порту %d не удался: %v (служба может не использовать TLS)", port, err))
		return false, err
	}
	verName := tls.VersionName(st.Version)
	cipher := tls.CipherSuiteName(st.CipherSuite)
	a.res.Services = append(a.res.Services, model.ServiceInfo{
		Port: port, Protocol: "tcp", Service: "https", Version: VersionUnknown,
		Basis: fmt.Sprintf("TLS handshake: %s, %s", verName, cipher), State: "open",
	})

	a.checkCertificate(ctx, port, st)

	// Устаревшие версии протокола: отдельное короткое рукопожатие на каждую версию.
	legacyRefused := false
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		s2, herr := a.handshake(ctx, port, v, v)
		if herr != nil {
			if ctx.Err() != nil {
				a.limit("проверка TLS прервана: " + ctx.Err().Error())
				return true, nil
			}
			legacyRefused = true
			continue // отказ не доказывает отключение версии — находки нет, но фиксируем ограничение
		}
		name := tls.VersionName(v)
		a.add(port, model.Finding{
			Component:   "TLS (протоколы)",
			Title:       fmt.Sprintf("Поддерживается устаревший протокол %s", name),
			Description: fmt.Sprintf("Сервер завершил рукопожатие по протоколу %s. Протоколы TLS 1.0 и 1.1 устарели (RFC 8996), содержат известные слабости и запрещены современными требованиями безопасности.", name),
			Status:      model.StatusConfirmed, Severity: model.SeverityHigh,
			SeverityRationale: "Прямое подтверждение: рукопожатие по устаревшему протоколу успешно; допускает атаки понижения защиты и использование слабых шифров. CVSS не присваивается (нет CVE).",
			Evidence:          fmt.Sprintf("TLS %s:%d принял рукопожатие с MinVersion=MaxVersion=%s; согласован шифр %s", a.target.Host, port, name, tls.CipherSuiteName(s2.CipherSuite)),
			Recommendation:    "Оставить только TLS 1.2 и TLS 1.3: nginx — ssl_protocols TLSv1.2 TLSv1.3; IIS — отключить TLS 1.0/1.1 в SCHANNEL (реестр или IIS Crypto); Apache — SSLProtocol -all +TLSv1.2 +TLSv1.3.",
		})
	}

	if legacyRefused {
		a.note("Отказ проб TLS 1.0/1.1 не гарантирует их отключение на сервере (причиной могли быть ограничения клиента Go или сетевой сбой)")
	}

	// Слабый шифр, выбранный сервером при обычном рукопожатии.
	up := strings.ToUpper(cipher)
	switch {
	case strings.Contains(up, "RC4") || strings.Contains(up, "3DES"):
		a.add(port, model.Finding{
			Component:   "TLS (шифры)",
			Title:       "Согласован слабый шифр TLS (RC4/3DES)",
			Description: "При обычном рукопожатии сервер выбрал набор шифров с RC4 или 3DES, считающийся небезопасным (RC4 — смещения потока, 3DES — атака Sweet32).",
			Status:      model.StatusConfirmed, Severity: model.SeverityMedium,
			SeverityRationale: "Слабый шифр реально согласован с сервером; эксплуатация требует перехвата трафика. CVSS не присваивается (нет CVE).",
			Evidence:          fmt.Sprintf("TLS %s:%d: %s, шифр %s", a.target.Host, port, verName, cipher),
			Recommendation:    "Отключить шифры RC4 и 3DES; использовать только AEAD-наборы (AES-GCM, ChaCha20-Poly1305) с ECDHE.",
		})
	case st.Version <= tls.VersionTLS12 && strings.Contains(up, "_CBC_"):
		a.add(port, model.Finding{
			Component:   "TLS (шифры)",
			Title:       "Согласован шифр TLS без AEAD (режим CBC)",
			Description: "При обычном рукопожатии сервер выбрал набор шифров в режиме CBC без AEAD. Такие наборы уязвимы к классу атак padding oracle (Lucky13) при несовершенной реализации; современная рекомендация — AEAD.",
			Status:      model.StatusConfirmed, Severity: model.SeverityLow,
			SeverityRationale: "Шифр не является сломанным, но не соответствует современным рекомендациям; эксплуатация сложна. CVSS не присваивается (нет CVE).",
			Evidence:          fmt.Sprintf("TLS %s:%d: %s, шифр %s", a.target.Host, port, verName, cipher),
			Recommendation:    "Предпочитать AEAD-наборы (TLS_ECDHE_*_WITH_AES_*_GCM_*, ChaCha20-Poly1305) и TLS 1.3; CBC-наборы отключить или поставить в конец списка.",
		})
	}
	a.note("Проверка шифров ограничена набором, согласованным при стандартном рукопожатии клиента Go (слабые наборы вроде RC4/3DES клиентом по умолчанию не предлагаются, полный перебор шифров не выполняется)")
	return true, nil
}

func certEvidence(host string, port int, c *x509.Certificate) string {
	var ips []string
	for _, ip := range c.IPAddresses {
		ips = append(ips, ip.String())
	}
	s := fmt.Sprintf("TLS %s:%d; Subject: %s; Issuer: %s; NotBefore: %s; NotAfter: %s; DNSNames: [%s]",
		host, port, c.Subject.String(), c.Issuer.String(),
		c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339), strings.Join(c.DNSNames, ", "))
	if len(ips) > 0 {
		s += "; IPAddresses: [" + strings.Join(ips, ", ") + "]"
	}
	return s
}

func isSelfSigned(c *x509.Certificate) bool {
	return len(c.RawIssuer) > 0 && string(c.RawIssuer) == string(c.RawSubject)
}

// weakSignature сообщает, использует ли сертификат подпись MD2/MD5/SHA-1.
func weakSignature(c *x509.Certificate) (string, bool) {
	switch c.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return c.SignatureAlgorithm.String(), true
	}
	return "", false
}

// shortRSAKey возвращает длину RSA-ключа, если она меньше 2048 бит.
func shortRSAKey(c *x509.Certificate) (int, bool) {
	if k, ok := c.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
		return k.N.BitLen(), true
	}
	return 0, false
}

func (a *tlsAuditor) checkCertificate(ctx context.Context, port int, st *tls.ConnectionState) {
	if len(st.PeerCertificates) == 0 {
		a.limit(fmt.Sprintf("порт %d: сервер не предъявил сертификат", port))
		return
	}
	chain := st.PeerCertificates
	leaf := chain[0]
	ev := certEvidence(a.target.Host, port, leaf)
	comp := "TLS-сертификат"
	now := a.now

	if now.After(leaf.NotAfter) {
		a.add(port, model.Finding{
			Component: comp, Title: "Сертификат TLS просрочен",
			Description: "Срок действия сертификата сервера истёк; браузеры и клиенты не доверяют такому сертификату.",
			Status:      model.StatusConfirmed, Severity: model.SeverityHigh,
			SeverityRationale: "Сертификат недействителен по сроку; пользователи получают ошибки или привыкают игнорировать предупреждения. CVSS не присваивается (нет CVE).",
			Evidence:          ev + fmt.Sprintf("; проверка выполнена %s", now.UTC().Format(time.RFC3339)),
			Recommendation:    "Перевыпустить и установить действующий сертификат; настроить автоматическое продление и мониторинг сроков.",
		})
	} else if now.Before(leaf.NotBefore) {
		a.add(port, model.Finding{
			Component: comp, Title: "Сертификат TLS ещё не действителен",
			Description: "Дата начала действия сертификата (NotBefore) в будущем относительно времени проверки.",
			Status:      model.StatusConfirmed, Severity: model.SeverityHigh,
			SeverityRationale: "Сертификат не принимается клиентами до даты начала действия. Возможна также неверная дата на сервере/сканере. CVSS не присваивается (нет CVE).",
			Evidence:          ev + fmt.Sprintf("; проверка выполнена %s", now.UTC().Format(time.RFC3339)),
			Recommendation:    "Проверить системное время сервера и установить сертификат с корректным периодом действия.",
		})
	} else if left := leaf.NotAfter.Sub(now); left < certExpirySoon {
		a.add(port, model.Finding{
			Component: comp, Title: "Срок действия сертификата TLS истекает менее чем через 30 дней",
			Description: "Сертификат скоро перестанет действовать; без продления сервис станет недоступен для клиентов с проверкой сертификата.",
			Status:      model.StatusConfirmed, Severity: model.SeverityLow,
			SeverityRationale: "Нарушения пока нет, но риск простоя при отсутствии продления. CVSS не присваивается (нет CVE).",
			Evidence:          ev + fmt.Sprintf("; до окончания срока: %d дн.", int(left.Hours()/24)),
			Recommendation:    "Продлить сертификат заранее; настроить автоматическое продление и оповещения.",
		})
	}

	if err := leaf.VerifyHostname(a.target.Host); err != nil {
		var he x509.HostnameError
		if errors.As(err, &he) {
			a.add(port, model.Finding{
				Component: comp, Title: "Имя хоста не соответствует сертификату TLS",
				Description: "Запрашиваемое имя хоста не входит в список имён сертификата (SAN/CN); клиенты выдают предупреждение о несоответствии имени.",
				Status:      model.StatusConfirmed, Severity: model.SeverityHigh,
				SeverityRationale: "Сертификат не подтверждает идентичность хоста, что допускает подмену сервера. CVSS не присваивается (нет CVE).",
				Evidence:          ev + "; проверяемое имя: " + a.target.Host + "; ошибка: " + err.Error(),
				Recommendation:    "Выпустить сертификат с SAN, включающим фактическое имя сервиса (в том числе при обращении по IP — IP SAN), либо обращаться по имени из сертификата.",
			})
		}
	}

	// Доверие к цепочке проверяем отдельно от срока и имени, чтобы они не маскировали друг друга.
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	vt := now
	if now.After(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		vt = leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{Roots: a.roots(), Intermediates: inter, CurrentTime: vt})
	if verr != nil {
		var ua x509.UnknownAuthorityError
		var sre x509.SystemRootsError
		switch {
		case errors.As(verr, &sre):
			a.limit("доверие к цепочке сертификатов не проверено: недоступно системное хранилище корневых сертификатов")
		case errors.As(verr, &ua):
			kind := "выдан неизвестным или недоверенным центром сертификации"
			if isSelfSigned(leaf) {
				kind = "является самоподписанным"
			}
			a.add(port, model.Finding{
				Component: comp, Title: "Сертификат TLS не доверенный (самоподписанный или неизвестный издатель)",
				Description: "Сертификат " + kind + ": цепочка не приводит к корневому сертификату из хранилища доверенных. Если сервис внутренний и использует корпоративный УЦ, это может быть ожидаемо, но клиентам без установленного корня такой сертификат недоступен для проверки.",
				Status:      model.StatusConfirmed, Severity: model.SeverityMedium,
				SeverityRationale: "Идентичность сервера нельзя проверить стандартным путём; пользователи приучаются игнорировать предупреждения. Для внутреннего корпоративного УЦ риск ниже. CVSS не присваивается (нет CVE).",
				Evidence:          ev + "; самоподписанный: " + strconv.FormatBool(isSelfSigned(leaf)) + "; ошибка проверки цепочки: " + verr.Error(),
				Recommendation:    "Использовать сертификат публичного УЦ либо корпоративного УЦ с распространением корневого сертификата на клиентов (GPO/MDM); самоподписанные сертификаты на рабочих сервисах не использовать.",
			})
		default:
			a.classifyVerifyError(port, leaf, ev, verr)
		}
	}

	for i, c := range chain {
		if i > 0 && isSelfSigned(c) {
			continue // подпись корневого сертификата не влияет на доверие
		}
		if alg, weak := weakSignature(c); weak {
			a.add(port, model.Finding{
				Component: comp, Title: "Слабый алгоритм подписи сертификата TLS (MD5/SHA-1)",
				Description: "Сертификат подписан с использованием хеш-функции MD5/SHA-1, для которой практически возможны коллизии; такие сертификаты не принимаются современными клиентами.",
				Status:      model.StatusConfirmed, Severity: model.SeverityMedium,
				SeverityRationale: "Подпись допускает подделку сертификата при достаточных ресурсах атакующего. CVSS не присваивается (нет CVE).",
				Evidence:          ev + fmt.Sprintf("; сертификат №%d в цепочке, алгоритм подписи: %s, Subject: %s", i, alg, c.Subject.String()),
				Recommendation:    "Перевыпустить сертификат с подписью SHA-256 или выше (RSA-SHA256, ECDSA-SHA256).",
			})
			break
		}
	}
	if bits, short := shortRSAKey(leaf); short {
		a.add(port, model.Finding{
			Component: comp, Title: "Короткий RSA-ключ сертификата TLS (менее 2048 бит)",
			Description: "Открытый ключ RSA сертификата короче 2048 бит и не соответствует современным требованиям стойкости.",
			Status:      model.StatusConfirmed, Severity: model.SeverityMedium,
			SeverityRationale: "Ключ короче рекомендуемого минимума; практическая атака требует значительных ресурсов. CVSS не присваивается (нет CVE).",
			Evidence:          ev + fmt.Sprintf("; длина RSA-ключа: %d бит", bits),
			Recommendation:    "Выпустить сертификат с RSA-ключом не менее 2048 бит (рекомендуется 3072) или ECDSA P-256.",
		})
	}
}

// auditHTTP обрабатывает http-цель: подтверждает HTTP без шифрования, при разрешённом 443 — HTTPS и редирект.
func (a *tlsAuditor) auditHTTP(ctx context.Context) {
	t := a.target
	if err := a.cfg.Wait(ctx); err != nil {
		a.res.Status, a.res.Error = model.CheckError, err.Error()
		return
	}
	client := &http.Client{
		Timeout:       a.timeout(),
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true, ResponseHeaderTimeout: a.timeout(), TLSClientConfig: &tls.Config{RootCAs: a.roots(), MinVersion: tls.VersionTLS10}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.NormalizedURL, nil)
	if err != nil {
		a.res.Status, a.res.Error = model.CheckError, "некорректный URL цели: "+err.Error()
		return
	}
	req.Header.Set("User-Agent", uaOf(a.cfg))
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if a.bo != nil {
		a.bo.note429(a.cfg, resp)
	}
	if err != nil {
		a.res.Status, a.res.Error = model.CheckError, "цель недоступна по HTTP: "+err.Error()
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16*1024))

	a.add(t.TargetPort, model.Finding{
		Component: "HTTP/HTTPS", Title: "Сервис доступен по незашифрованному протоколу HTTP",
		Description: "Сервис отвечает по HTTP без TLS: передаваемые данные, cookies и учётные данные могут быть перехвачены или изменены в сети.",
		Status:      model.StatusConfirmed, Severity: model.SeverityMedium,
		SeverityRationale: "Подтверждён успешный HTTP-ответ без шифрования; последствия зависят от того, какие данные передаются. CVSS не присваивается (нет CVE).",
		Evidence:          fmt.Sprintf("GET %s -> HTTP %d (схема http, TLS не используется)", t.NormalizedURL, resp.StatusCode),
		Recommendation:    "Перевести сервис на HTTPS (TLS 1.2/1.3), настроить постоянный редирект HTTP→HTTPS и HSTS; доступ по HTTP закрыть или ограничить.",
	})

	httpsPorts := httpsPortsFor(t)
	if len(httpsPorts) == 0 {
		if t.HTTPSPort > 0 {
			a.note(fmt.Sprintf("HTTPS-порт %d из CSV не входит в AllowedPorts: проверка доступности HTTPS и редиректа HTTP→HTTPS пропущена", t.HTTPSPort))
		} else {
			a.note(fmt.Sprintf("Порт %d не входит в AllowedPorts: проверка доступности HTTPS и редиректа HTTP→HTTPS пропущена", httpsStdPort))
		}
		return
	}
	state, why := classifyHTTPSRedirect(t, resp)
	if why != "" {
		a.note(why)
	}
	for _, hp := range httpsPorts {
		ok, derr := a.auditPort(ctx, hp)
		if !ok {
			if derr != nil {
				var df dialFailure
				if errors.As(derr, &df) {
					a.note(fmt.Sprintf("HTTPS на порту %d недоступен: %v", hp, derr))
				}
			}
			continue
		}
		if state == noRedirect {
			title := "HTTP не перенаправляет на HTTPS при доступном HTTPS на порту 443"
			if hp != httpsStdPort {
				title = fmt.Sprintf("HTTP не перенаправляет на HTTPS при доступном HTTPS на порту %d", hp)
			}
			a.add(t.TargetPort, model.Finding{
				Component: "HTTP/HTTPS", Title: title,
				Description: "Сервис доступен по HTTPS, но обращение по HTTP не приводит к редиректу на HTTPS, поэтому пользователи могут продолжать работать без шифрования.",
				Status:      model.StatusConfirmed, Severity: model.SeverityLow,
				SeverityRationale: "Защищённый вариант существует, но не принудителен. CVSS не присваивается (нет CVE).",
				Evidence:          fmt.Sprintf("GET %s -> HTTP %d без редиректа на https; TLS handshake на порту %d выполнен", t.NormalizedURL, resp.StatusCode, hp),
				Recommendation:    "Настроить постоянный редирект (301/308) с HTTP на HTTPS и включить HSTS.",
			})
		}
	}
}

// httpsPortsFor выбирает разрешённые HTTPS-порты для http-цели (всегда подмножество AllowedPorts, без порта самой цели):
//  1. если в CSV задан https_port — только он (и только если он разрешён);
//  2. иначе стандартный порт 443, если он разрешён;
//  3. иначе — дополнительные разрешённые порты цели, если их не больше двух (иначе неоднозначно, какой из них HTTPS).
func httpsPortsFor(t model.Target) []int {
	if t.HTTPSPort > 0 {
		if t.HTTPSPort != t.TargetPort && portAllowed(t, t.HTTPSPort) {
			return []int{t.HTTPSPort}
		}
		return nil
	}
	if portAllowed(t, httpsStdPort) && t.TargetPort != httpsStdPort {
		return []int{httpsStdPort}
	}
	var extra []int
	for _, p := range t.AllowedPorts {
		if p != t.TargetPort && p != httpsStdPort {
			extra = append(extra, p)
		}
	}
	if len(extra) >= 1 && len(extra) <= 2 {
		return extra
	}
	return nil
}

// redirectState — результат оценки редиректа HTTP→HTTPS.
type redirectState int

const (
	noRedirect           redirectState = iota // ответ 2xx без редиректа — можно утверждать, что редиректа нет
	redirectToHTTPS                           // 3xx на HTTPS-URL внутри scope
	redirectNotEvaluated                      // редирект вне scope, не на HTTPS, ошибка Location или код >= 400
)

// classifyHTTPSRedirect оценивает ответ HTTP-цели (без следования редиректам).
// Находка «нет редиректа» допустима только при noRedirect.
func classifyHTTPSRedirect(t model.Target, resp *http.Response) (redirectState, string) {
	code := resp.StatusCode
	switch {
	case code >= 200 && code < 300:
		return noRedirect, ""
	case code >= 300 && code < 400:
		loc, err := resp.Location()
		if err != nil {
			return redirectNotEvaluated, fmt.Sprintf("ответ HTTP %d без корректного Location: наличие редиректа HTTP→HTTPS не оценено", code)
		}
		if strings.EqualFold(loc.Scheme, "https") {
			if scope.AllowRedirect(t, loc) {
				return redirectToHTTPS, ""
			}
			return redirectNotEvaluated, "Редирект HTTP→HTTPS ведёт вне scope и не оценён: " + loc.String()
		}
		return redirectNotEvaluated, "редирект на " + loc.String() + " (не HTTPS) не прослеживался: наличие редиректа HTTP→HTTPS не оценено"
	}
	return redirectNotEvaluated, fmt.Sprintf("ответ HTTP %d: наличие редиректа HTTP→HTTPS не оценивалось", code)
}

// uaOf возвращает User-Agent модуля.
func uaOf(cfg Config) string {
	if cfg.UserAgent != "" {
		return cfg.UserAgent
	}
	return "rusal-web-audit/0.1 (safe scan)"
}

// classifyVerifyError обрабатывает ошибки leaf.Verify, не относящиеся к недоверенному издателю.
// Ни одна ошибка не теряется: известные причины — находка, остальные — Limitation с текстом ошибки.
func (a *tlsAuditor) classifyVerifyError(port int, leaf *x509.Certificate, ev string, verr error) {
	const comp = "TLS-сертификат"
	var cie x509.CertificateInvalidError
	if !errors.As(verr, &cie) {
		a.limit("проверка цепочки сертификатов завершилась неклассифицированной ошибкой: " + verr.Error())
		return
	}
	switch cie.Reason {
	case x509.IncompatibleUsage:
		a.add(port, model.Finding{
			Component: comp, Title: "Назначение сертификата TLS (ExtKeyUsage) не допускает аутентификацию сервера",
			Description: "Расширение Extended Key Usage сертификата (или цепочки) не содержит serverAuth: клиенты, проверяющие назначение ключа, отвергнут такой сертификат для HTTPS.",
			Status:      model.StatusConfirmed, Severity: model.SeverityMedium,
			SeverityRationale: "Сертификат не предназначен для TLS-сервера; проверка идентичности сервера стандартными клиентами невозможна. CVSS не присваивается (нет CVE).",
			Evidence:          ev + fmt.Sprintf("; ExtKeyUsage листа: %v; ошибка проверки: %s", leaf.ExtKeyUsage, verr.Error()),
			Recommendation:    "Перевыпустить сертификат с Extended Key Usage = serverAuth (TLS Web Server Authentication).",
		})
	case x509.Expired:
		if cie.Cert != nil && !cie.Cert.Equal(leaf) {
			// При просроченном листе цепочка проверяется на середину его срока. Если этот момент выпал
			// за срок действия УЦ, который сейчас действителен, находка была бы ложной.
			if !a.now.Before(cie.Cert.NotBefore) && !a.now.After(cie.Cert.NotAfter) {
				a.note("Цепочка сертификатов проверена по сроку действия на текущее время: просроченный листовой сертификат не позволяет проверить её на дату его выдачи")
				return
			}
			a.add(port, model.Finding{
				Component: comp, Title: "Промежуточный сертификат цепочки TLS вне срока действия",
				Description: "Срок действия промежуточного сертификата цепочки истёк (или ещё не наступил), из-за чего цепочка не проходит проверку даже при действующем листовом сертификате.",
				Status:      model.StatusConfirmed, Severity: model.SeverityMedium,
				SeverityRationale: "Цепочка доверия недействительна; клиенты выдают ошибку сертификата. CVSS не присваивается (нет CVE).",
				Evidence:          ev + fmt.Sprintf("; промежуточный: Subject: %s; NotBefore: %s; NotAfter: %s; ошибка: %s", cie.Cert.Subject.String(), cie.Cert.NotBefore.UTC().Format(time.RFC3339), cie.Cert.NotAfter.UTC().Format(time.RFC3339), verr.Error()),
				Recommendation:    "Обновить на сервере цепочку промежуточных сертификатов (fullchain) на актуальную от УЦ.",
			})
			return
		}
		// срок листового сертификата уже оценён отдельно (проверка выполнялась на дату внутри его срока)
		a.limit("проверка цепочки сертификатов: " + verr.Error())
	default:
		a.limit("проверка цепочки сертификатов завершилась ошибкой: " + verr.Error())
	}
}
