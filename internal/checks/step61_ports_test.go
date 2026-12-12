package checks

import (
	"context"
	"crypto/tls"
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

func srvPort(t *testing.T, rawURL string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(rawURL, "http://"), "https://"))
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

// tlsSNIServer — TLS-сервер, запоминающий SNI и число соединений.
func tlsSNIServer(t *testing.T, ca *testCA) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var sni []string
	cfg := &tls.Config{
		Certificates: []tls.Certificate{issueCert(t, certOpts{dns: []string{"localhost"}, ips: loopback, ca: ca})},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			sni = append(sni, h.ServerName)
			mu.Unlock()
			return nil, nil
		},
	}
	srv := startTLSServer(t, cfg)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), sni...) }
}

func TestTLSAuditHTTPTargetUsesHTTPSPortFromCSV(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	tlsSrv, snis := tlsSNIServer(t, ca)
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer httpSrv.Close()
	hp := srvPort(t, tlsSrv.URL)

	tg := mustTarget(t, strings.Replace(httpSrv.URL, "127.0.0.1", "localhost", 1))
	tg.AllowedPorts = []int{tg.TargetPort, hp}
	tg.HTTPSPort = hp
	res := TLSAudit{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second})
	if len(snis()) == 0 {
		t.Fatalf("HTTPS-порт из CSV не проверялся; limitation=%q services=%+v", res.Limitation, res.Services)
	}
	for _, s := range snis() {
		if s != "localhost" {
			t.Errorf("SNI=%q, ожидался localhost (имя цели)", s)
		}
	}
	f := findTitle(res, "HTTP не перенаправляет на HTTPS")
	if f == nil || !strings.Contains(f.Title, strconv.Itoa(hp)) {
		t.Errorf("ожидалась находка об отсутствии редиректа с указанием порта %d: %s", hp, titles(res.Findings))
	}
	if trustFinding(res) != nil {
		t.Errorf("доверенный сертификат помечен недоверенным: %s", titles(res.Findings))
	}
}

func TestTLSAuditHTTPSPortNotAllowedIsNotProbed(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	tlsSrv, snis := tlsSNIServer(t, ca)
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer httpSrv.Close()
	hp := srvPort(t, tlsSrv.URL)

	tg := mustTarget(t, httpSrv.URL)
	tg.HTTPSPort = hp // порт НЕ входит в AllowedPorts
	res := TLSAudit{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second})
	if len(snis()) != 0 {
		t.Errorf("неразрешённый HTTPS-порт был проверен")
	}
	if !strings.Contains(res.Limitation, "не входит в AllowedPorts") {
		t.Errorf("Limitation: %q", res.Limitation)
	}
}

func TestTLSAuditHTTPTargetExtraAllowedPortProbedWhen443OutOfScope(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	tlsSrv, snis := tlsSNIServer(t, ca)
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer httpSrv.Close()
	hp := srvPort(t, tlsSrv.URL)
	if hp == 443 {
		t.Skip("порт совпал с 443")
	}
	tg := mustTarget(t, httpSrv.URL)
	tg.AllowedPorts = []int{tg.TargetPort, hp}
	TLSAudit{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second})
	if len(snis()) == 0 {
		t.Error("разрешённый дополнительный порт не проверен как HTTPS")
	}
}

func TestHTTPSPortsFor(t *testing.T) {
	mk := func(tp int, allowed []int, https int) model.Target {
		return model.Target{TargetPort: tp, AllowedPorts: allowed, HTTPSPort: https}
	}
	cases := []struct {
		t    model.Target
		want string
	}{
		{mk(80, []int{80}, 0), "[]"},
		{mk(80, []int{80, 443}, 0), "[443]"},
		{mk(80, []int{80, 8443}, 0), "[8443]"},
		{mk(80, []int{80, 8443, 9443}, 0), "[8443 9443]"},
		{mk(80, []int{80, 8443, 9443, 10443}, 0), "[]"}, // >2 дополнительных — неоднозначно
		{mk(80, []int{80, 8443}, 8443), "[8443]"},
		{mk(80, []int{80, 8443}, 9443), "[]"}, // https_port не разрешён
		{mk(80, []int{80, 443, 8443}, 8443), "[8443]"},
	}
	for _, c := range cases {
		if got := httpsPortsFor(c.t); len(got) != len(strings.Fields(strings.Trim(c.want, "[]"))) {
			t.Errorf("%+v: %v, ожидалось %s", c.t, got, c.want)
		}
	}
}
