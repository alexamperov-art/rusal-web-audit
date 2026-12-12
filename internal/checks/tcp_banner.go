package checks

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"rusal-web-audit/internal/model"
)

// TCPBanner — проверка TCP-портов строго в пределах target.AllowedPorts, снятие баннеров
// и определение служб/версий (раздел 3.2 кейса). Открытый порт сам по себе не считается уязвимостью.
type TCPBanner struct{}

const (
	tcpBannerName    = "tcp_banner"
	tcpMaxParallel   = 4
	tcpPortTimeoutMx = 3 * time.Second
	tcpPassiveWait   = 700 * time.Millisecond
	tcpProbeWait     = 1500 * time.Millisecond
	VersionUnknown   = "unknown"
)

func (TCPBanner) Name() string { return tcpBannerName }

// portOutcome — результат по одному порту.
type portOutcome struct {
	port     int
	state    string // open | closed | filtered | cancelled
	svc      model.ServiceInfo
	findings []model.Finding
	note     string
	// httpSkipped — HTTP-зонд не отправлялся из-за ограничения пути цели на дополнительном порту.
	httpSkipped bool
}

func portTimeout(cfg Config) time.Duration {
	d := cfg.Timeout
	if d <= 0 || d > tcpPortTimeoutMx {
		d = tcpPortTimeoutMx
	}
	return d
}

// Run проверяет порты target.AllowedPorts (до 4 одновременно), собирает службы и обоснованные находки.
func (TCPBanner) Run(ctx context.Context, target model.Target, cfg Config) model.CheckResult {
	start := time.Now()
	res := model.CheckResult{Module: tcpBannerName, Status: model.CheckOK, Findings: []model.Finding{}, Services: []model.ServiceInfo{}}
	defer func() { res.DurationMs = time.Since(start).Milliseconds() }()

	ports := uniqueSortedPorts(target.AllowedPorts)
	if len(ports) == 0 {
		res.Status, res.Limitation = model.CheckSkipped, "нет разрешённых портов для проверки"
		return res
	}
	if target.Host == "" {
		res.Status, res.Error = model.CheckError, "у цели не задан хост"
		return res
	}

	outs := make([]portOutcome, len(ports))
	sem := make(chan struct{}, tcpMaxParallel)
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(i, p int) {
			defer wg.Done()
			defer func() { <-sem }()
			outs[i] = probePort(ctx, target, cfg, p)
		}(i, p)
	}
	wg.Wait()

	var closed, filtered, cancelled []int
	httpSkipped := false
	for _, o := range outs {
		if o.httpSkipped {
			httpSkipped = true
		}
		switch o.state {
		case "open":
			res.Services = append(res.Services, o.svc)
			res.Findings = append(res.Findings, o.findings...)
		case "closed":
			closed = append(closed, o.port)
		case "filtered":
			filtered = append(filtered, o.port)
		default:
			cancelled = append(cancelled, o.port)
		}
	}

	allCancelled := len(cancelled) == len(ports)
	var lims []string

	if len(filtered) > 0 {
		lims = append(lims, "нет ответа (таймаут/фильтрация) на портах: "+joinPorts(filtered))
	}
	if len(cancelled) > 0 {
		lims = append(lims, "проверка прервана, не проверены порты: "+joinPorts(cancelled))
		if res.Status == model.CheckOK {
			res.Status = model.CheckPartial
		}
	}
	if httpSkipped {
		lims = append(lims, "HTTP-зонд на дополнительных портах пропущен из-за ограничения пути цели")
	}
	// Итог по портам — чтобы в отчёте были видны закрытые/не ответившие порты.
	lims = append(lims, fmt.Sprintf("проверено портов: %d (%s); открыто: %d; закрыто: %d%s; закрытые порты и сам факт открытого порта не являются уязвимостью",
		len(ports), joinPorts(ports), len(res.Services), len(closed), filteredSuffix(filtered)))
	if len(res.Services) == 0 && allCancelled {
		res.Status = model.CheckError
		res.Error = "проверка портов не выполнена (отмена/таймаут)"
	} else if len(filtered) > 0 || len(cancelled) > 0 {
		if res.Status == model.CheckOK {
			res.Status = model.CheckPartial
		}
	}
	res.Limitation = strings.Join(lims, "; ")
	sort.Slice(res.Services, func(i, j int) bool { return res.Services[i].Port < res.Services[j].Port })
	return res
}

func filteredSuffix(f []int) string {
	if len(f) == 0 {
		return ""
	}
	return "; без ответа: " + strconv.Itoa(len(f))
}

func uniqueSortedPorts(in []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, p := range in {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

func joinPorts(p []int) string {
	s := make([]string, len(p))
	for i, v := range p {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, ",")
}

func dial(ctx context.Context, host string, port int, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

// readSome читает доступные байты до maxWait или закрытия соединения.
func readSome(conn net.Conn, maxWait time.Duration, limit int) []byte {
	_ = conn.SetReadDeadline(time.Now().Add(maxWait))
	buf := make([]byte, 0, 512)
	tmp := make([]byte, 1024)
	for len(buf) < limit {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			// для текстовых баннеров достаточно первой порции; дочитываем только если пришла неполная строка
			if bytes.ContainsAny(buf, "\n") || len(buf) >= 256 {
				break
			}
		}
		if err != nil {
			break
		}
	}
	return buf
}

func probePort(ctx context.Context, target model.Target, cfg Config, port int) portOutcome {
	o := portOutcome{port: port}
	to := portTimeout(cfg)
	if err := cfg.Wait(ctx); err != nil {
		o.state = "cancelled"
		return o
	}
	conn, err := dial(ctx, target.Host, port, to)
	if err != nil {
		if ctx.Err() != nil {
			o.state = "cancelled"
		} else if isRefused(err) {
			o.state = "closed"
		} else {
			o.state = "filtered"
		}
		return o
	}
	o.state = "open"
	stop1 := context.AfterFunc(ctx, func() { _ = conn.Close() })

	// Путь и Host для HEAD: путь цели — только на порту цели; нестандартный порт — в Host.
	reqPath := "/"
	if port == target.TargetPort {
		if u, perr := url.Parse(target.NormalizedURL); perr == nil {
			if ru := u.RequestURI(); ru != "" {
				reqPath = ru
			}
		}
	}
	// Если у цели есть непустой путь (не "/"), на дополнительных портах HTTP-зонд "HEAD /"
	// не отправляется вообще (ни по HTTP, ни поверх TLS): путь цели ограничивает scope.
	httpAllowed := true
	if port != target.TargetPort {
		if u, perr := url.Parse(target.NormalizedURL); perr == nil && u.Path != "" && u.Path != "/" {
			httpAllowed = false
		}
	}
	hostHeader := target.Host
	if strings.Contains(hostHeader, ":") {
		hostHeader = "[" + hostHeader + "]"
	}
	if port != 80 && port != 443 {
		hostHeader = net.JoinHostPort(target.Host, strconv.Itoa(port))
	}

	// 1) Пассивный баннер.
	passive := readSome(conn, minDur(tcpPassiveWait, to), 4096)
	stop1()
	conn.Close()

	det := detection{service: "unknown", version: VersionUnknown}
	basis := ""
	var evidence string
	if len(bytes.TrimSpace(passive)) > 0 {
		det = parseBanner(passive)
		basis = "TCP banner: " + printable(passive, 120)
		evidence = fmt.Sprintf("TCP %s:%d — сервер прислал баннер: %q", target.Host, port, printable(passive, 200))
	} else {
		// 2) Порт молчит. На типовых портах — безопасные read-only пробы PostgreSQL / Redis,
		// затем короткий TLS handshake и HTTP HEAD.
		var tlsInfo string
		probed := false
		switch port {
		case postgresDefaultPort:
			if pr := probePostgres(ctx, target, cfg, port); pr.matched {
				det, basis, evidence, probed = pr.det, pr.basis, pr.evidence, true
			}
		case redisDefaultPort:
			if pr := probeRedis(ctx, target, cfg, port); pr.matched {
				det, basis, evidence, probed = pr.det, pr.basis, pr.evidence, true
			}
		}
		if probed {
			o.svc = model.ServiceInfo{Port: port, Protocol: "tcp", Service: det.service, Version: det.version, Basis: basis, State: "open"}
			o.findings = serviceFindings(target, port, det, evidence)
			return o
		}
		if err := cfg.Wait(ctx); err == nil {
			if c2, derr := dial(ctx, target.Host, port, to); derr == nil {
				stop2 := context.AfterFunc(ctx, func() { _ = c2.Close() })
				tc := tls.Client(c2, &tls.Config{RootCAs: cfg.RootCAs, InsecureSkipVerify: true, ServerName: tlsServerName(target.Host)}) // #nosec G402 — только идентификация TLS-службы
				_ = tc.SetDeadline(time.Now().Add(minDur(tcpProbeWait, to)))
				herr := tc.HandshakeContext(ctx)
				if herr == nil {
					st := tc.ConnectionState()
					tlsInfo = fmt.Sprintf("TLS %s", tlsVersionName(st.Version))
					if st.NegotiatedProtocol != "" {
						tlsInfo += ", ALPN " + st.NegotiatedProtocol
					}
					det.service = "tls"
					basis = "TLS handshake: " + tlsInfo
					evidence = fmt.Sprintf("TCP %s:%d — выполнен TLS handshake (%s)", target.Host, port, tlsInfo)
					// HTTP поверх TLS: HEAD для заголовка Server.
					if !httpAllowed {
						o.httpSkipped = true
					} else if body, ok := httpHead(tc, reqPath, hostHeader); ok {
						if s, v, srv := parseHTTP(body); s != "" {
							det.service, det.version = "https", v
							basis = "HTTPS HEAD " + srv
							evidence += "; ответ на HEAD " + reqPath + ": " + firstLine(body)
							if srv != "" {
								evidence += "; " + srv
							}
						}
					}
				}
				stop2()
				tc.Close()
			}
		}
		if det.service == "unknown" && !httpAllowed {
			o.httpSkipped = true
		} else if det.service == "unknown" {
			if err := cfg.Wait(ctx); err == nil {
				if c3, derr := dial(ctx, target.Host, port, to); derr == nil {
					stop3 := context.AfterFunc(ctx, func() { _ = c3.Close() })
					_ = c3.SetDeadline(time.Now().Add(minDur(tcpProbeWait, to)))
					if body, ok := httpHead(c3, reqPath, hostHeader); ok {
						if s, v, srv := parseHTTP(body); s != "" {
							det.service, det.version = "http", v
							basis = "HTTP HEAD " + srv
							evidence = fmt.Sprintf("TCP %s:%d — ответ на HEAD %s: %s", target.Host, port, reqPath, firstLine(body))
							if srv != "" {
								evidence += "; " + srv
							}
						}
					}
					stop3()
					c3.Close()
				}
			}
		}
		if basis == "" {
			basis = "TCP connect: порт открыт, баннер не получен; TLS/HTTP-зонды не дали ответа"
			evidence = fmt.Sprintf("TCP %s:%d — соединение установлено, данных не получено", target.Host, port)
		}
	}

	if det.service == "" {
		det.service = "unknown"
	}
	if det.version == "" {
		det.version = VersionUnknown
	}
	o.svc = model.ServiceInfo{Port: port, Protocol: "tcp", Service: det.service, Version: det.version, Basis: basis, State: "open"}
	o.findings = serviceFindings(target, port, det, evidence)
	return o
}

// Типовые порты для безопасных read-only проб молчащих служб (Шаг 4.1).
// Пробы отправляются ТОЛЬКО на этих портах и только если пассивный баннер пуст.
const (
	redisDefaultPort    = 6379
	postgresDefaultPort = 5432
)

// pgSSLRequest — 8-байтовый PostgreSQL SSLRequest (длина 8, код 80877103); авторизация не выполняется.
var pgSSLRequest = []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

// probeResult — результат одной read-only пробы.
type probeResult struct {
	det      detection
	basis    string
	evidence string
	matched  bool
}

// readOnce читает одну порцию ответа (до limit байт) или завершает по таймауту.
func readOnce(conn net.Conn, maxWait time.Duration, limit int) []byte {
	_ = conn.SetReadDeadline(time.Now().Add(maxWait))
	buf := make([]byte, limit)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return nil
	}
	return buf[:n]
}

// probeExchange открывает новое соединение (после cfg.Wait), отправляет payload и читает ответ.
func probeExchange(ctx context.Context, target model.Target, cfg Config, port int, payload []byte, limit int) ([]byte, bool) {
	if err := cfg.Wait(ctx); err != nil {
		return nil, false
	}
	to := portTimeout(cfg)
	c, err := dial(ctx, target.Host, port, to)
	if err != nil {
		return nil, false
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(minDur(tcpProbeWait, to)))
	if _, err := c.Write(payload); err != nil {
		return nil, false
	}
	return readOnce(c, minDur(tcpProbeWait, to), limit), true
}

// probePostgres отправляет SSLRequest; ответ 'S' (SSL поддерживается) или 'N' подтверждает PostgreSQL.
func probePostgres(ctx context.Context, target model.Target, cfg Config, port int) probeResult {
	resp, ok := probeExchange(ctx, target, cfg, port, pgSSLRequest, 8)
	if !ok || len(resp) != 1 || (resp[0] != 'S' && resp[0] != 'N') {
		return probeResult{}
	}
	ssl := "сервер не поддерживает SSL ('N')"
	if resp[0] == 'S' {
		ssl = "сервер поддерживает SSL ('S')"
	}
	return probeResult{matched: true, det: detection{service: "postgresql", version: VersionUnknown, product: "PostgreSQL"},
		basis:    "PostgreSQL SSLRequest response",
		evidence: fmt.Sprintf("TCP %s:%d — на SSLRequest (00 00 00 08 04 d2 16 2f) получен ответ '%c': %s; авторизация не выполнялась", target.Host, port, resp[0], ssl)}
}

// probeRedis отправляет PING\r\n; +PONG — Redis без аутентификации, -NOAUTH — Redis с аутентификацией.
func probeRedis(ctx context.Context, target model.Target, cfg Config, port int) probeResult {
	resp, ok := probeExchange(ctx, target, cfg, port, []byte("PING\r\n"), 512)
	if !ok {
		return probeResult{}
	}
	s := strings.TrimSpace(string(resp))
	switch {
	case strings.HasPrefix(s, "+PONG"):
		return probeResult{matched: true, det: detection{service: "redis", version: VersionUnknown, product: "Redis", noAuth: true},
			basis:    "Redis PING response: +PONG",
			evidence: fmt.Sprintf("TCP %s:%d — на PING получен ответ %q (без аутентификации)", target.Host, port, printable(resp, 80))}
	case strings.HasPrefix(s, "-NOAUTH"):
		return probeResult{matched: true, det: detection{service: "redis", version: VersionUnknown, product: "Redis"},
			basis:    "Redis PING response: -NOAUTH",
			evidence: fmt.Sprintf("TCP %s:%d — на PING получен ответ %q (требуется аутентификация)", target.Host, port, printable(resp, 80))}
	}
	return probeResult{}
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func isRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

func tlsServerName(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	return host
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// httpHead отправляет безопасный HEAD <path> и читает начало ответа.
func httpHead(conn net.Conn, reqPath, host string) ([]byte, bool) {
	if reqPath == "" {
		reqPath = "/"
	}
	req := "HEAD " + reqPath + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: rusal-web-audit/0.1 (safe scan)\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, false
	}
	var buf bytes.Buffer
	r := bufio.NewReader(conn)
	for buf.Len() < 16*1024 {
		line, err := r.ReadBytes('\n')
		buf.Write(line)
		if err != nil {
			break
		}
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			break
		}
	}
	b := buf.Bytes()
	return b, bytes.HasPrefix(b, []byte("HTTP/"))
}

func firstLine(b []byte) string {
	s := string(b)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// parseHTTP возвращает ("http", версия, "Server header: ...") если ответ — HTTP.
func parseHTTP(b []byte) (string, string, string) {
	if !bytes.HasPrefix(b, []byte("HTTP/")) {
		return "", "", ""
	}
	server := ""
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "server") {
			server = strings.TrimSpace(v)
			break
		}
	}
	if server == "" {
		return "http", VersionUnknown, "(заголовок Server отсутствует)"
	}
	ver := VersionUnknown
	if m := productVersionRe.FindStringSubmatch(server); m != nil {
		ver = m[1] + "/" + m[2]
	}
	return "http", ver, "Server header: " + server
}

func printable(b []byte, max int) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			sb.WriteByte(c)
		} else if c == '\n' || c == '\r' || c == '\t' {
			sb.WriteByte(' ')
		} else {
			sb.WriteByte('.')
		}
		if sb.Len() >= max {
			break
		}
	}
	return strings.TrimSpace(sb.String())
}
