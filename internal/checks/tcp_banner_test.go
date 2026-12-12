package checks

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
)

// bannerServer поднимает TCP-мок: при подключении отправляет banner (если не пустой) и держит соединение.
type mockSrv struct {
	port  int
	conns int
	mu    sync.Mutex
	ln    net.Listener
}

func startMock(t *testing.T, banner []byte) *mockSrv {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockSrv{port: ln.Addr().(*net.TCPAddr).Port, ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			m.mu.Lock()
			m.conns++
			m.mu.Unlock()
			go func(c net.Conn) {
				defer c.Close()
				if len(banner) > 0 {
					_, _ = c.Write(banner)
				}
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 512)
				_, _ = c.Read(buf)
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return m
}

func (m *mockSrv) count() int { m.mu.Lock(); defer m.mu.Unlock(); return m.conns }

func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

func tcpTarget(ports ...int) model.Target {
	return model.Target{RawURL: "http://127.0.0.1", NormalizedURL: "http://127.0.0.1/", Scheme: "http", Host: "127.0.0.1", TargetPort: 80, AllowedPorts: ports}
}

func runTCP(t *testing.T, tg model.Target) model.CheckResult {
	t.Helper()
	return TCPBanner{}.Run(context.Background(), tg, Config{Timeout: 2 * time.Second})
}

func svcFor(res model.CheckResult, port int) (model.ServiceInfo, bool) {
	for _, s := range res.Services {
		if s.Port == port {
			return s, true
		}
	}
	return model.ServiceInfo{}, false
}

func TestTCPBannerSSH(t *testing.T) {
	m := startMock(t, []byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"))
	res := runTCP(t, tcpTarget(m.port))
	s, ok := svcFor(res, m.port)
	if !ok {
		t.Fatalf("порт не найден среди служб: %+v", res)
	}
	if s.Service != "ssh" || s.Version != "OpenSSH 8.9p1" || !strings.HasPrefix(s.Basis, "TCP banner: SSH-2.0-OpenSSH_8.9p1") || s.State != "open" || s.Protocol != "tcp" {
		t.Errorf("неверная служба: %+v", s)
	}
	if len(res.Findings) != 1 || res.Findings[0].Severity != model.SeverityInfo || res.Findings[0].CVSSv31 != nil || res.Findings[0].Evidence == "" {
		t.Errorf("ожидали одну info-находку о раскрытии версии без CVSS: %+v", res.Findings)
	}
}

func TestTCPBannerFTPInsecure(t *testing.T) {
	m := startMock(t, []byte("220 vsFTPd 3.0.5\r\n"))
	res := runTCP(t, tcpTarget(m.port))
	s, ok := svcFor(res, m.port)
	if !ok || s.Service != "ftp" || s.Version != "vsFTPd 3.0.5" {
		t.Fatalf("служба: %+v ok=%v", s, ok)
	}
	var insecure, version bool
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "FTP-сервис") {
			insecure = true
			if f.Severity != model.SeverityMedium || f.Status != model.StatusPotential || f.CVSSv31 != nil || f.SeverityRationale == "" || f.Recommendation == "" || !strings.Contains(f.Title, "не подтверждена") {
				t.Errorf("FTP-находка должна быть potential/medium с честным заголовком: %+v", f)
			}
		}
		if strings.Contains(f.Title, "Раскрытие версии") {
			version = true
		}
	}
	if !insecure || !version {
		t.Errorf("находки: %+v", res.Findings)
	}
}

func TestTCPBannerSMTPNoVersion(t *testing.T) {
	m := startMock(t, []byte("220 mail.example ESMTP Postfix\r\n"))
	res := runTCP(t, tcpTarget(m.port))
	s, _ := svcFor(res, m.port)
	if s.Service != "smtp" || s.Version != "unknown" {
		t.Errorf("smtp: %+v", s)
	}
	if len(res.Findings) != 0 {
		t.Errorf("SMTP без версии не должен давать находок: %+v", res.Findings)
	}
}

func TestTCPBannerHTTPProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("ожидали HEAD, получили %s", r.Method)
		}
		w.Header().Set("Server", "nginx/1.22.1")
	}))
	defer srv.Close()
	_, ps, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(ps)
	res := runTCP(t, tcpTarget(port))
	s, ok := svcFor(res, port)
	if !ok || s.Service != "http" || s.Version != "nginx/1.22.1" || !strings.Contains(s.Basis, "HTTP HEAD Server header: nginx/1.22.1") {
		t.Fatalf("http: %+v ok=%v", s, ok)
	}
	if len(res.Findings) != 0 {
		t.Errorf("HTTP-версия обрабатывается http_baseline, tcp_banner не должен дублировать: %+v", res.Findings)
	}
}

func TestTCPBannerHTTPSProbe(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
	}))
	defer srv.Close()
	_, ps, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	port, _ := strconv.Atoi(ps)
	res := runTCP(t, tcpTarget(port))
	s, ok := svcFor(res, port)
	if !ok || s.Service != "https" || s.Version != "Microsoft-IIS/10.0" {
		t.Fatalf("https: %+v ok=%v", s, ok)
	}
}

func TestTCPBannerSilentPort(t *testing.T) {
	m := startMock(t, nil)
	res := runTCP(t, tcpTarget(m.port))
	s, ok := svcFor(res, m.port)
	if !ok || s.Version != "unknown" || s.Service != "unknown" || s.State != "open" {
		t.Fatalf("молчащий порт: %+v ok=%v", s, ok)
	}
	if len(res.Findings) != 0 {
		t.Errorf("открытый порт сам по себе не уязвимость: %+v", res.Findings)
	}
}

func TestTCPBannerClosedPort(t *testing.T) {
	p := closedPort(t)
	res := runTCP(t, tcpTarget(p))
	if len(res.Services) != 0 || len(res.Findings) != 0 {
		t.Errorf("закрытый порт: %+v", res)
	}
	if res.Status != model.CheckOK || res.Error != "" {
		t.Errorf("закрытый порт не должен давать ошибку: %s %s", res.Status, res.Error)
	}
}

func TestTCPBannerStrictAllowedPorts(t *testing.T) {
	allowed := startMock(t, []byte("SSH-2.0-OpenSSH_8.9p1\r\n"))
	other := startMock(t, []byte("220 vsFTPd 3.0.5\r\n"))
	res := runTCP(t, tcpTarget(allowed.port))
	if len(res.Services) != 1 || res.Services[0].Port != allowed.port {
		t.Errorf("службы: %+v", res.Services)
	}
	if other.count() != 0 {
		t.Errorf("порт вне AllowedPorts был просканирован (%d подключений)", other.count())
	}
	if allowed.count() == 0 {
		t.Error("разрешённый порт не проверялся")
	}
}

func TestTCPBannerEmptyAllowed(t *testing.T) {
	res := runTCP(t, tcpTarget())
	if res.Status != model.CheckSkipped {
		t.Errorf("статус %s", res.Status)
	}
}

func TestTCPBannerParallelManyPorts(t *testing.T) {
	var ports []int
	for i := 0; i < 6; i++ {
		ports = append(ports, startMock(t, []byte("SSH-2.0-OpenSSH_9.0\r\n")).port)
	}
	ports = append(ports, closedPort(t))
	start := time.Now()
	res := runTCP(t, tcpTarget(ports...))
	if len(res.Services) != 6 {
		t.Errorf("служб %d, ожидали 6", len(res.Services))
	}
	for i := 1; i < len(res.Services); i++ {
		if res.Services[i-1].Port > res.Services[i].Port {
			t.Error("службы не отсортированы по порту")
		}
	}
	if time.Since(start) > 10*time.Second {
		t.Error("слишком долго")
	}
}

func TestParseBanner(t *testing.T) {
	cases := []struct {
		in               string
		service, version string
	}{
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n", "ssh", "OpenSSH 8.9p1"},
		{"SSH-2.0-dropbear\r\n", "ssh", "unknown"},
		{"220 vsFTPd 3.0.5\r\n", "ftp", "vsFTPd 3.0.5"},
		{"220 ProFTPD 1.3.5 Server ready\r\n", "ftp", "ProFTPD 1.3.5"},
		{"220 mail.example ESMTP Postfix\r\n", "smtp", "unknown"},
		{"220 mail.example ESMTP Postfix 3.6.4\r\n", "smtp", "Postfix 3.6.4"},
		{"220 Welcome\r\n", "unknown", "unknown"},
		{"+OK Dovecot ready.\r\n", "pop3", "unknown"},
		{"* OK IMAP4rev1 Server ready\r\n", "imap", "unknown"},
		{"garbage", "unknown", "unknown"},
	}
	for _, c := range cases {
		d := parseBanner([]byte(c.in))
		if d.service != c.service || d.version != c.version {
			t.Errorf("%q: %+v, ожидали %s/%s", c.in, d, c.service, c.version)
		}
	}
	if d := parseBanner([]byte{0xff, 0xfd, 0x18, 0xff, 0xfb, 0x01}); d.service != "telnet" {
		t.Errorf("telnet: %+v", d)
	}
	mysql := append([]byte{0x4a, 0x00, 0x00, 0x00, 0x0a}, append([]byte("8.0.32"), 0)...)
	if d := parseBanner(mysql); d.service != "mysql" || d.version != "8.0.32" {
		t.Errorf("mysql: %+v", d)
	}
}

func TestDefaultRegistryHasTCPBanner(t *testing.T) {
	if _, ok := DefaultRegistry().Get("tcp_banner"); !ok {
		t.Error("tcp_banner не зарегистрирован")
	}
}
