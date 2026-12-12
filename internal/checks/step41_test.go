package checks

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/ratelimit"
)

// scriptSrv — TCP-мок: при подключении шлёт banner (если есть), затем отвечает reply на полученные данные.
type scriptSrv struct {
	port     int
	mu       sync.Mutex
	received [][]byte
}

func startScript(t *testing.T, port int, banner []byte, reply func(req []byte) []byte) *scriptSrv {
	t.Helper()
	addr := "127.0.0.1:0"
	if port != 0 {
		addr = "127.0.0.1:" + strconv.Itoa(port)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("порт %d недоступен для теста: %v", port, err)
	}
	s := &scriptSrv{port: ln.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if len(banner) > 0 {
					_, _ = c.Write(banner)
				}
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 1024)
				n, _ := c.Read(buf)
				req := append([]byte(nil), buf[:max(n, 0)]...)
				s.mu.Lock()
				s.received = append(s.received, req)
				s.mu.Unlock()
				if reply != nil && n > 0 {
					if r := reply(req); len(r) > 0 {
						_, _ = c.Write(r)
					}
				}
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *scriptSrv) reqs() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.received...)
}

func mysqlPacket(version string) []byte {
	payload := append([]byte{0x0a}, append([]byte(version), 0)...)
	payload = append(payload, make([]byte, 20)...)
	n := len(payload)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), 0x00}, payload...)
}

func TestTCPBannerMySQLMariaDBHandshake(t *testing.T) {
	my := startScript(t, 0, mysqlPacket("8.0.36"), nil)
	maria := startScript(t, 0, mysqlPacket("10.11.6-MariaDB"), nil)
	res := runTCP(t, tcpTarget(my.port, maria.port))
	s, _ := svcFor(res, my.port)
	if s.Service != "mysql" || s.Version != "8.0.36" || !strings.HasPrefix(s.Basis, "TCP banner") {
		t.Errorf("mysql: %+v", s)
	}
	s, _ = svcFor(res, maria.port)
	if s.Service != "mariadb" || s.Version != "10.11.6-MariaDB" {
		t.Errorf("mariadb: %+v", s)
	}
	// пассивно: клиент не отправлял ни байта
	for _, r := range append(my.reqs(), maria.reqs()...) {
		if len(r) != 0 {
			t.Errorf("в MySQL отправлены байты: %q", r)
		}
	}
}

func TestTCPBannerPostgresSSLRequest(t *testing.T) {
	for _, ans := range []byte{'S', 'N'} {
		t.Run(string(ans), func(t *testing.T) {
			srv := startScript(t, postgresDefaultPort, nil, func(req []byte) []byte {
				if bytes.Equal(req, pgSSLRequest) {
					return []byte{ans}
				}
				return nil
			})
			res := runTCP(t, tcpTarget(srv.port))
			s, ok := svcFor(res, srv.port)
			if !ok || s.Service != "postgresql" || s.Version != "unknown" || s.Basis != "PostgreSQL SSLRequest response" {
				t.Errorf("ответ %c: %+v", ans, s)
			}
			if len(res.Findings) != 0 {
				t.Errorf("PostgreSQL без версии не должен давать находок: %s", titles(res.Findings))
			}
			sent := false
			for _, r := range srv.reqs() {
				if bytes.Equal(r, pgSSLRequest) {
					sent = true
				}
				if bytes.HasPrefix(r, []byte("HEAD")) {
					t.Errorf("после ответа PostgreSQL отправлен HTTP HEAD")
				}
			}
			if !sent {
				t.Errorf("SSLRequest не отправлен: %q", srv.reqs())
			}
		})
	}
}

func TestTCPBannerPostgresRejectsOtherAnswers(t *testing.T) {
	srv := startScript(t, postgresDefaultPort, nil, func(req []byte) []byte {
		if bytes.Equal(req, pgSSLRequest) {
			return []byte("X")
		}
		return nil
	})
	res := runTCP(t, tcpTarget(srv.port))
	if s, _ := svcFor(res, srv.port); s.Service == "postgresql" {
		t.Errorf("нестандартный ответ принят за PostgreSQL: %+v", s)
	}
}

func TestTCPBannerRedisProbe(t *testing.T) {
	pong := startScript(t, redisDefaultPort, nil, func(req []byte) []byte {
		if bytes.Equal(req, []byte("PING\r\n")) {
			return []byte("+PONG\r\n")
		}
		return nil
	})
	res := runTCP(t, tcpTarget(pong.port))
	s, _ := svcFor(res, pong.port)
	if s.Service != "redis" || s.Version != "unknown" {
		t.Errorf("redis +PONG: %+v", s)
	}
	f := findTitle(res, "Redis доступен без аутентификации")
	if f == nil || f.Status != model.StatusConfirmed || f.Severity != model.SeverityHigh || f.Port != pong.port || f.CVSSv31 != nil {
		t.Errorf("находка Redis без аутентификации: %+v (%s)", f, titles(res.Findings))
	}
	for _, r := range pong.reqs() {
		if len(r) > 0 && !bytes.Equal(r, []byte("PING\r\n")) {
			t.Errorf("в Redis отправлено что-то кроме PING: %q", r)
		}
	}
}

func TestTCPBannerRedisNoAuth(t *testing.T) {
	srv := startScript(t, redisDefaultPort, nil, func(req []byte) []byte {
		if bytes.Equal(req, []byte("PING\r\n")) {
			return []byte("-NOAUTH Authentication required.\r\n")
		}
		return nil
	})
	res := runTCP(t, tcpTarget(srv.port))
	s, _ := svcFor(res, srv.port)
	if s.Service != "redis" || s.Version != "unknown" || !strings.Contains(s.Basis, "-NOAUTH") {
		t.Errorf("redis -NOAUTH: %+v", s)
	}
	if findTitle(res, "без аутентификации") != nil {
		t.Errorf("при -NOAUTH не должно быть находки об отсутствии аутентификации: %s", titles(res.Findings))
	}
}

func TestTCPBannerNoRedisProbeOnOtherPorts(t *testing.T) {
	srv := startScript(t, 0, nil, func(req []byte) []byte { return []byte("+PONG\r\n") })
	if srv.port == redisDefaultPort || srv.port == postgresDefaultPort {
		t.Skip("случайный порт совпал с типовым")
	}
	_ = runTCP(t, tcpTarget(srv.port))
	for _, r := range srv.reqs() {
		if bytes.HasPrefix(r, []byte("PING")) || bytes.Equal(r, pgSSLRequest) {
			t.Errorf("проба Redis/PostgreSQL отправлена на нетиповой порт %d: %q", srv.port, r)
		}
	}
}

func TestTCPBannerProbesRespectRateLimit(t *testing.T) {
	srv := startScript(t, redisDefaultPort, nil, func(req []byte) []byte { return []byte("-NOAUTH Authentication required.\r\n") })
	// 2 rps: connect (пассивно) + проба PING => не быстрее ~500 мс
	start := time.Now()
	_ = TCPBanner{}.Run(context.Background(), tcpTarget(srv.port), Config{Timeout: 2 * time.Second, Limiter: ratelimit.New(2)})
	if d := time.Since(start); d < 450*time.Millisecond {
		t.Errorf("проба Redis не ждёт лимитер: %v", d)
	}
}

func TestParseBannerMailAndFTPProducts(t *testing.T) {
	cases := []struct{ in, service, version string }{
		{"SSH-2.0-dropbear_2022.83\r\n", "ssh", "dropbear 2022.83"},
		{"220 ProFTPD 1.3.6 Server (ProFTPD)\r\n", "ftp", "ProFTPD 1.3.6"},
		{"220---------- Welcome to Pure-FTPd ----------\r\n220-You are user number 1 of 50 allowed.\r\n", "ftp", "unknown"},
		{"220 Microsoft FTP Service\r\n", "ftp", "unknown"},
		{"220 ftp.example.com Microsoft FTP Service Version: 10.0.14393.0 ready\r\n", "ftp", "Microsoft FTP Service 10.0.14393.0"},
		{"220 mail.example.com Microsoft ESMTP MAIL Service, Version: 10.0.14393.0 ready at Mon\r\n", "smtp", "Microsoft ESMTP 10.0.14393.0"},
		{"220 mail.example.com ESMTP Exim 4.96\r\n", "smtp", "Exim 4.96"},
		{"220 mail.example.com ESMTP Sendmail 8.15.2\r\n", "smtp", "Sendmail 8.15.2"},
		{"+OK Dovecot (Ubuntu) ready.\r\n", "pop3", "unknown"},
		{"+OK Dovecot ready <abc@host>\r\n", "pop3", "unknown"},
		{"+OK POP3 server ready (Cyrus POP3 3.4.3)\r\n", "pop3", "unknown"},
		{"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", "imap", "unknown"},
		{"* OK Courier-IMAP ready. Copyright 1998-2011\r\n", "imap", "unknown"},
	}
	for _, c := range cases {
		d := parseBanner([]byte(c.in))
		if d.service != c.service || !strings.EqualFold(d.version, c.version) {
			t.Errorf("%q: %s/%s, ожидали %s/%s", c.in, d.service, d.version, c.service, c.version)
		}
	}
}

func TestTCPBannerMailServicesIntegration(t *testing.T) {
	smtp := startMock(t, []byte("220 mail.example.com ESMTP Postfix\r\n"))
	pop := startMock(t, []byte("+OK Dovecot ready.\r\n"))
	imap := startMock(t, []byte("* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n"))
	res := runTCP(t, tcpTarget(smtp.port, pop.port, imap.port))
	for port, want := range map[int]string{smtp.port: "smtp", pop.port: "pop3", imap.port: "imap"} {
		if s, _ := svcFor(res, port); s.Service != want || s.Version != "unknown" {
			t.Errorf("порт %d: %+v, ожидали %s", port, s, want)
		}
	}
	for _, f := range res.Findings {
		if f.Severity != model.SeverityInfo {
			t.Errorf("неожиданная находка: %+v", f)
		}
	}
}
