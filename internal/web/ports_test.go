package web

import (
	"encoding/json"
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
)

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

// sshBannerServer — локальный TCP-мок с пассивным баннером SSH (имитация службы на extra_port).
func sshBannerServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_, _ = c.Write([]byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"))
				time.Sleep(100 * time.Millisecond)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	return portOf(t, ln.Addr().String())
}

func runPortsCase(t *testing.T, e *env, csv, ports string) (map[int]model.ServiceInfo, []model.Target, runResp) {
	t.Helper()
	fields := map[string]string{"checks": "tcp_banner", "cve": "false", "rps": "2", "module_timeout_sec": "60"}
	if ports != "" {
		fields["ports"] = ports
	}
	resp, b := e.postMultipart(fields, "targets.csv", csv)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("создание: %d %s", resp.StatusCode, b)
	}
	r := e.waitFinal(decodeRun(t, b).ID, 90*time.Second)
	if r.Status != StatusDone || len(r.Targets) != 1 {
		t.Fatalf("итог: %s %+v", r.Status, r.Run)
	}
	_, rb := e.do(http.MethodGet, "/api/runs/"+r.ID+"/files/"+r.Targets[0].Slug+".json", nil, "")
	var rep model.TargetReport
	if err := json.Unmarshal(rb, &rep); err != nil {
		t.Fatal(err)
	}
	svcs := map[int]model.ServiceInfo{}
	for _, s := range rep.Services {
		svcs[s.Port] = s
	}
	return svcs, []model.Target{rep.Target}, r
}

// Пустой ports + targets.csv с http_port/https_port/extra_port: персональные порты (в т.ч. нестандартный https_port
// и extra_port) попадают в AllowedPorts и реально сканируются; заданный ports их ограничивает (и это отражено в журнале).
func TestCSVPersonalPortsNotCutWhenPortsEmpty(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer web.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "tls ok") }))
	defer tlsSrv.Close()
	httpPort, httpsPort, extraPort := portOf(t, web.Listener.Addr().String()), portOf(t, tlsSrv.Listener.Addr().String()), sshBannerServer(t)
	csv := fmt.Sprintf("url,http_port,https_port,extra_port\nhttp://127.0.0.1:%d,%d,%d,%d\n", httpPort, httpPort, httpsPort, extraPort)

	e := newEnv(t, "", ServerOptions{})
	svcs, tg, run := runPortsCase(t, e, csv, "")
	want := map[int]bool{httpPort: true, httpsPort: true, extraPort: true}
	for p := range want {
		if _, ok := svcs[p]; !ok {
			t.Errorf("порт %d из CSV не сканировался (службы: %v)", p, keys(svcs))
		}
	}
	got := map[int]bool{}
	for _, p := range tg[0].AllowedPorts {
		got[p] = true
	}
	for p := range want {
		if !got[p] {
			t.Errorf("AllowedPorts %v не содержит %d", tg[0].AllowedPorts, p)
		}
	}
	if tg[0].HTTPSPort != httpsPort {
		t.Errorf("HTTPSPort=%d, ожидался нестандартный %d", tg[0].HTTPSPort, httpsPort)
	}
	if s := svcs[extraPort]; s.State != "open" || !strings.Contains(strings.ToLower(s.Service+" "+s.Version), "ssh") && !strings.Contains(strings.ToLower(s.Version), "openssh") {
		t.Errorf("extra_port: служба %+v, ожидался SSH-баннер OpenSSH", s)
	}
	if run.Params.Ports != "" {
		t.Errorf("ports в параметрах запуска: %q", run.Params.Ports)
	}
	for _, ev := range run.Events {
		if strings.Contains(ev.Text, "внимание: задан фильтр портов") {
			t.Error("предупреждение о фильтре портов при пустом ports")
		}
	}

	// Заданный ports (как «443,80» в жалобе) ограничивает персональные порты — это поведение зафиксировано и видно в журнале.
	svcs2, _, run2 := runPortsCase(t, e, csv, "443,80")
	if _, ok := svcs2[extraPort]; ok {
		t.Errorf("с ports=443,80 extra_port %d не должен сканироваться", extraPort)
	}
	if _, ok := svcs2[httpsPort]; ok {
		t.Errorf("с ports=443,80 https_port %d не должен сканироваться", httpsPort)
	}
	warned := false
	for _, ev := range run2.Events {
		warned = warned || strings.Contains(ev.Text, "внимание: задан фильтр портов")
	}
	if !warned {
		t.Error("нет предупреждения в журнале о том, что фильтр портов ограничивает порты CSV")
	}
}

func keys(m map[int]model.ServiceInfo) []int {
	var out []int
	for k := range m {
		out = append(out, k)
	}
	return out
}

// UI не подставляет порты по умолчанию: поле пустое, сбрасывается при загрузке; CVE включена по умолчанию.
func TestUIPortsFieldEmptyAndCVEOnByDefault(t *testing.T) {
	b, _ := staticFS.ReadFile("static/index.html")
	html := string(b)
	i := strings.Index(html, `id="ports"`)
	if i < 0 {
		t.Fatal("нет поля ports")
	}
	tag := html[i : i+strings.Index(html[i:], ">")]
	if strings.Contains(tag, "value=") {
		t.Errorf("поле ports имеет значение по умолчанию: %s", tag)
	}
	if !strings.Contains(tag, "placeholder=") || !strings.Contains(tag, `autocomplete="off"`) {
		t.Errorf("у поля ports нет placeholder/autocomplete=off: %s", tag)
	}
	j := strings.Index(html, `id="cve"`)
	if j < 0 || !strings.Contains(html[j:j+80], "checked") {
		t.Error("тумблер CVE (офлайн) не включён по умолчанию")
	}
	js, _ := staticFS.ReadFile("static/app.js")
	for _, want := range []string{`$("ports").value = ""`, `$("cve").checked = true`, "p.cve !== false"} {
		if !strings.Contains(string(js), want) {
			t.Errorf("app.js: нет %q", want)
		}
	}
}
