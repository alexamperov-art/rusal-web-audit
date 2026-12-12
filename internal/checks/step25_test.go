package checks

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/ratelimit"
	"rusal-web-audit/internal/scope"
)

func customTarget(t *testing.T, raw, ports string) model.Target {
	t.Helper()
	pf, err := scope.ParsePortFilter(ports)
	if err != nil {
		t.Fatal(err)
	}
	tg, err := scope.ParseTarget(raw, pf)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func portOf(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	_, ps, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	p, _ := strconv.Atoi(ps)
	return p
}

// ---------- http_baseline ----------

func TestHTTPBaselineSkipsHeaderFindingsOnErrorStatus(t *testing.T) {
	for _, code := range []int{404, 500} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(code)
		}))
		res := HTTPBaseline{}.Run(context.Background(), mustTarget(t, srv.URL), Config{Timeout: 3 * time.Second})
		srv.Close()
		if len(res.Findings) != 0 {
			t.Errorf("HTTP %d: ложные header-находки: %s", code, titles(res.Findings))
		}
		if !strings.Contains(res.Limitation, fmt.Sprintf("Ответ HTTP %d: проверка заголовков безопасности пропущена", code)) || res.Status != model.CheckPartial {
			t.Errorf("HTTP %d: status=%s lim=%q", code, res.Status, res.Limitation)
		}
	}
}

func TestHTTPBaselineServerWithoutVersionIsUnknown(t *testing.T) {
	for _, hdr := range []string{"nginx", "Microsoft-IIS"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", hdr)
			w.Header().Set("X-Content-Type-Options", "nosniff")
		}))
		res := HTTPBaseline{}.Run(context.Background(), mustTarget(t, srv.URL), Config{Timeout: 3 * time.Second})
		srv.Close()
		if len(res.Services) != 1 || res.Services[0].Version != "unknown" || !strings.Contains(res.Services[0].Basis, "Server: "+hdr) {
			t.Errorf("Server: %s -> %+v", hdr, res.Services)
		}
	}
}

func TestHTTPBaselineRedirectToAllowedPort(t *testing.T) {
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Server", "nginx/1.25.3")
	}))
	defer second.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL+"/", http.StatusFound)
	}))
	defer first.Close()
	p1, p2 := portOf(t, first), portOf(t, second)

	// порт редиректа разрешён -> редирект выполняется, служба записывается на фактический порт
	res := HTTPBaseline{}.Run(context.Background(), customTarget(t, first.URL, strconv.Itoa(p2)), Config{Timeout: 3 * time.Second})
	if res.Status != model.CheckOK || len(res.Services) != 1 || res.Services[0].Port != p2 || res.Services[0].Version != "nginx/1.25.3" {
		t.Errorf("разрешённый порт: status=%s lim=%q services=%+v", res.Status, res.Limitation, res.Services)
	}
	// порт не разрешён -> редирект не выполняется
	res = HTTPBaseline{}.Run(context.Background(), customTarget(t, first.URL, ""), Config{Timeout: 3 * time.Second})
	if res.Status != model.CheckPartial || !strings.Contains(res.Limitation, "вне scope") {
		t.Errorf("запрещённый порт: status=%s lim=%q", res.Status, res.Limitation)
	}
	if len(res.Services) != 1 || res.Services[0].Port != p1 {
		t.Errorf("служба должна остаться на порту цели: %+v", res.Services)
	}
}

func TestHTTPBaselineRedirectOutsidePathPrefix(t *testing.T) {
	hit := false
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/team-03/app1":
			http.Redirect(w, r, "/team-04/app2", http.StatusFound)
		case "/team-03/app1/ok":
			w.WriteHeader(200)
		default:
			hit = true
		}
	}))
	defer srv.Close()
	res := HTTPBaseline{}.Run(context.Background(), mustTarget(t, srv.URL+"/team-03/app1"), Config{Timeout: 3 * time.Second})
	if hit {
		t.Fatal("редирект на другой подпуть был выполнен")
	}
	if !strings.Contains(res.Limitation, "вне scope") {
		t.Errorf("lim=%q", res.Limitation)
	}
}

func TestHTTPBaselineRedirectsRespectRateLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/a", http.StatusFound)
		case "/a":
			http.Redirect(w, r, "/b", http.StatusFound)
		default:
			w.Header().Set("X-Content-Type-Options", "nosniff")
		}
	}))
	defer srv.Close()
	start := time.Now()
	// 10 rps => 100 мс между запросами; 3 запроса (1 + 2 редиректа) => >= ~200 мс
	res := HTTPBaseline{}.Run(context.Background(), mustTarget(t, srv.URL), Config{Timeout: 3 * time.Second, Limiter: ratelimit.New(10)})
	if res.Status == model.CheckError {
		t.Fatal(res.Error)
	}
	if d := time.Since(start); d < 180*time.Millisecond {
		t.Errorf("редиректы не ждали лимитер: %v", d)
	}
}

// ---------- tcp_banner ----------

// reqMock отвечает на HEAD как HTTP-сервер и запоминает первую строку запроса и заголовок Host.
type reqMock struct {
	port int
	mu   sync.Mutex
	line string
	host string
}

func startReqMock(t *testing.T) *reqMock {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &reqMock{port: ln.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				br := bufio.NewReader(c)
				first, err := br.ReadString('\n')
				if err != nil || !strings.HasPrefix(first, "HEAD ") {
					return
				}
				host := ""
				for {
					l, err := br.ReadString('\n')
					if err != nil || strings.TrimSpace(l) == "" {
						break
					}
					if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(k, "host") {
						host = strings.TrimSpace(v)
					}
				}
				m.mu.Lock()
				m.line, m.host = strings.TrimSpace(first), host
				m.mu.Unlock()
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n"))
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return m
}

func (m *reqMock) got() (string, string) { m.mu.Lock(); defer m.mu.Unlock(); return m.line, m.host }

func TestTCPBannerHeadUsesTargetPathAndHostPort(t *testing.T) {
	targetMock := startReqMock(t)
	otherMock := startReqMock(t)
	tg := model.Target{
		RawURL: "x", NormalizedURL: fmt.Sprintf("http://127.0.0.1:%d/team-03/app1?x=1", targetMock.port),
		Scheme: "http", Host: "127.0.0.1", TargetPort: targetMock.port, AllowedPorts: []int{targetMock.port, otherMock.port},
	}
	res := TCPBanner{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second})
	line, host := targetMock.got()
	if line != "HEAD /team-03/app1?x=1 HTTP/1.1" {
		t.Errorf("запрос на порту цели: %q", line)
	}
	if host != fmt.Sprintf("127.0.0.1:%d", targetMock.port) {
		t.Errorf("Host для нестандартного порта: %q", host)
	}
	// на дополнительном порту при ограничении пути цели HEAD не отправляется (см. step26_test.go)
	if line, _ = otherMock.got(); line != "" {
		t.Errorf("доп. порт получил HEAD при ограничении пути: %q", line)
	}
	s, ok := svcFor(res, targetMock.port)
	if !ok || s.Service != "http" || s.Version != "nginx/1.24.0" {
		t.Errorf("служба: %+v", s)
	}
}

func TestTCPBannerNmapFailureKeepsPartialResults(t *testing.T) {
	ssh := startMock(t, []byte("SSH-2.0-OpenSSH_8.9p1\r\n"))
	ftp := startMock(t, []byte("220 vsFTPd 3.0.5\r\n"))
	origLook, origRun := nmapLookPath, nmapRun
	defer func() { nmapLookPath, nmapRun = origLook, origRun }()
	nmapLookPath = func(string) (string, error) { return "/usr/bin/nmap", nil }

	for name, run := range map[string]func(context.Context, string, string, []int, time.Duration) ([]byte, error){
		"таймаут": func(context.Context, string, string, []int, time.Duration) ([]byte, error) {
			return nil, fmt.Errorf("nmap прерван по таймауту/отмене: %w", context.DeadlineExceeded)
		},
		"битый XML": func(context.Context, string, string, []int, time.Duration) ([]byte, error) {
			return []byte("<nmaprun><host"), nil
		},
	} {
		nmapRun = run
		res := TCPBanner{}.Run(context.Background(), tcpTarget(ssh.port, ftp.port), Config{Timeout: 2 * time.Second, UseNmap: true})
		if res.Status != model.CheckPartial || res.Error != "" {
			t.Errorf("%s: status=%s err=%q", name, res.Status, res.Error)
		}
		if len(res.Services) != 2 || len(res.Findings) == 0 {
			t.Errorf("%s: собранные результаты потеряны: services=%d findings=%d", name, len(res.Services), len(res.Findings))
		}
		if !strings.Contains(res.Limitation, "nmap") {
			t.Errorf("%s: причина не записана: %q", name, res.Limitation)
		}
	}
	// nmap не найден — тоже partial с пояснением
	nmapLookPath = func(string) (string, error) { return "", fmt.Errorf("nope") }
	res := TCPBanner{}.Run(context.Background(), tcpTarget(ssh.port), Config{Timeout: 2 * time.Second, UseNmap: true})
	if res.Status != model.CheckPartial || !strings.Contains(res.Limitation, "nmap не найден") || len(res.Services) != 1 {
		t.Errorf("nmap не найден: %s %q", res.Status, res.Limitation)
	}
}

func TestNmapBudgetAndArgs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, ok := nmapBudget(ctx, Config{Timeout: time.Second})
	if !ok || d > 7*time.Second || d < 6*time.Second {
		t.Errorf("бюджет при дедлайне 10с: %v %v (ожидали ~7с)", d, ok)
	}
	short, c2 := context.WithTimeout(context.Background(), 4*time.Second)
	defer c2()
	if _, ok := nmapBudget(short, Config{}); ok {
		t.Error("при остатке < 5с nmap запускаться не должен")
	}
	if d, ok := nmapBudget(context.Background(), Config{Timeout: 2 * time.Second}); !ok || d != 6*time.Second {
		t.Errorf("без дедлайна: %v", d)
	}
	if d, _ := nmapBudget(context.Background(), Config{Timeout: 30 * time.Second}); d != 45*time.Second {
		t.Errorf("потолок 45с: %v", d)
	}
	if d, _ := nmapBudget(context.Background(), Config{}); d != 45*time.Second {
		t.Errorf("по умолчанию: %v", d)
	}
	args := strings.Join(nmapArgs("h.example", []int{22, 80}, 20*time.Second), " ")
	for _, want := range []string{"-n", "--host-timeout 18s", "-sT", "-sV", "-p 22,80", "-oX -", "h.example"} {
		if !strings.Contains(args, want) {
			t.Errorf("в аргументах nmap нет %q: %s", want, args)
		}
	}
}

func TestTCPBannerNmapUsesContextBudget(t *testing.T) {
	ssh := startMock(t, []byte("SSH-2.0-OpenSSH_8.9p1\r\n"))
	origLook, origRun := nmapLookPath, nmapRun
	defer func() { nmapLookPath, nmapRun = origLook, origRun }()
	nmapLookPath = func(string) (string, error) { return "/usr/bin/nmap", nil }
	var got time.Duration
	nmapRun = func(_ context.Context, _, _ string, _ []int, to time.Duration) ([]byte, error) {
		got = to
		return []byte("<nmaprun></nmaprun>"), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = TCPBanner{}.Run(ctx, tcpTarget(ssh.port), Config{Timeout: 2 * time.Second, UseNmap: true})
	if got <= 0 || got > 7*time.Second {
		t.Errorf("таймаут nmap %v должен быть <= остаток-3с (~7с)", got)
	}
}

func TestTCPBannerNmapClosedCounterConsistent(t *testing.T) {
	p := closedPort(t)
	origLook, origRun := nmapLookPath, nmapRun
	defer func() { nmapLookPath, nmapRun = origLook, origRun }()
	nmapLookPath = func(string) (string, error) { return "/usr/bin/nmap", nil }
	nmapRun = func(context.Context, string, string, []int, time.Duration) ([]byte, error) {
		return []byte(fmt.Sprintf(`<nmaprun><host><ports><port protocol="tcp" portid="%d"><state state="open"/><service name="redis" product="Redis" version="6.0.16"/></port></ports></host></nmaprun>`, p)), nil
	}
	res := TCPBanner{}.Run(context.Background(), tcpTarget(p), Config{Timeout: 2 * time.Second, UseNmap: true})
	if _, ok := svcFor(res, p); !ok {
		t.Fatalf("nmap-служба не добавлена: %+v", res.Services)
	}
	if !strings.Contains(res.Limitation, "открыто: 1; закрыто: 0") {
		t.Errorf("сводка противоречит таблице служб: %q", res.Limitation)
	}
}
