package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
)

// mockAPIs поднимает единый httptest-сервер, имитирующий NVD (GET) и OSV (POST), и записывает ВСЁ, что пришло по сети.
type mockAPIs struct {
	srv   *httptest.Server
	mu    sync.Mutex
	reqs  []string
	fail  bool
	count int
}

func newMock(t *testing.T) *mockAPIs {
	m := &mockAPIs{}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 0)
		if r.Body != nil {
			buf := make([]byte, 1<<16)
			n, _ := r.Body.Read(buf)
			body = buf[:n]
		}
		var hdr strings.Builder
		for k, v := range r.Header {
			hdr.WriteString(k + "=" + strings.Join(v, ",") + ";")
		}
		m.mu.Lock()
		m.count++
		m.reqs = append(m.reqs, fmt.Sprintf("%s %s HOST=%s HDR=%s BODY=%s", r.Method, r.URL.String(), r.Host, hdr.String(), body))
		fail := m.fail
		m.mu.Unlock()
		if fail {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/rest/json/cves/2.0"):
			fmt.Fprint(w, `{"vulnerabilities":[
 {"cve":{"id":"CVE-2030-11111","descriptions":[{"lang":"en","value":"Test vuln in nginx"}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}}},
 {"cve":{"id":"CVE-2021-23017","descriptions":[{"lang":"en","value":"dup of offline"}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":7.7,"vectorString":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:L"}}]}}},
 {"cve":{"id":"CVE-2030-22222","descriptions":[{"lang":"en","value":"bad score"}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":3.0,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}}},
 {"cve":{"id":"CVE-2030-33333","descriptions":[{"lang":"en","value":"no v3.1"}],"metrics":{}}},
 {"cve":{"id":"NOT-A-CVE","descriptions":[],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}}}
]}`)
		case r.URL.Path == "/v1/query":
			fmt.Fprint(w, `{"vulns":[
 {"id":"GHSA-xxxx-yyyy-zzzz","aliases":["CVE-2030-44444"],"summary":"Test django vuln","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],"affected":[{"package":{"name":"django"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"99.0.1"}]}]}]},
 {"id":"PYSEC-1","aliases":[],"summary":"no cve","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]},
 {"id":"GHSA-aaaa","aliases":["CVE-2030-55555"],"summary":"v4 only","severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"}]}
]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockAPIs) opts(extra func(*Options)) Options {
	o := Options{Enabled: true, Online: true, NVDBase: m.srv.URL, OSVBase: m.srv.URL, NVDInterval: -1, RequestTimeout: 2 * time.Second}
	if extra != nil {
		extra(&o)
	}
	return o
}

func (m *mockAPIs) all() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.reqs...)
}

func secretRep() model.TargetReport {
	rep := repWith(
		svc(80, "http", "nginx/1.18.0", "HTTP-заголовок Server: nginx/1.18.0"),
		svc(8081, "http", "Django/3.2.1", ""),
	)
	rep.Target = model.Target{RawURL: "http://secret-host.internal.corp:8081/private/path?token=SECRET123", NormalizedURL: "http://secret-host.internal.corp:8081/private/path",
		Host: "secret-host.internal.corp", TargetPort: 8081, Scheme: "http"}
	return rep
}

// КРАСНАЯ ЛИНИЯ: наружу уходит только (product, version) — ни хоста, ни IP, ни пути, ни порта цели, ни заголовков из ответов.
func TestOnlineSendsOnlyProductVersion(t *testing.T) {
	m := newMock(t)
	rep := secretRep()
	rep.Services = append(rep.Services, svc(443, "https", "10.1.2.3-lab", "Set-Cookie: sid=TOPSECRET"))
	res := Analyze(context.Background(), rep, m.opts(nil))
	reqs := m.all()
	if len(reqs) < 2 {
		t.Fatalf("ожидались онлайн-запросы (NVD+OSV), получено %d", len(reqs))
	}
	for _, r := range reqs {
		low := strings.ToLower(r)
		for _, bad := range []string{"secret-host", "internal", "corp", "8081", "private", "token", "secret123", "topsecret", "10.1.2.3", "app.example", "sid="} {
			if strings.Contains(low, bad) {
				t.Errorf("утечка %q в онлайн-запросе: %s", bad, r)
			}
		}
	}
	sawNVD, sawOSV := false, false
	for _, r := range reqs {
		if strings.HasPrefix(r, "GET /rest/json/cves/2.0?") && strings.Contains(r, "cpeName=cpe%3A2.3%3Aa%3Af5%3Anginx%3A1.18.0") {
			sawNVD = true
		}
		if strings.HasPrefix(r, "POST /v1/query") && strings.Contains(r, `"version":"3.2.1"`) && strings.Contains(r, `"name":"django"`) {
			sawOSV = true
		}
		if !strings.Contains(r, "User-Agent=rusal-web-audit-cve") {
			t.Errorf("неожиданный User-Agent: %s", r)
		}
	}
	if !sawNVD || !sawOSV {
		t.Errorf("запросы NVD/OSV сформированы неверно: nvd=%v osv=%v\n%s", sawNVD, sawOSV, strings.Join(reqs, "\n"))
	}
	m2 := cveIDs(res.Findings)
	if f, ok := m2["CVE-2030-11111"]; !ok || f.CVSSSource != SourceNVD || *f.CVSSv31 != 9.8 || f.Severity != model.SeverityCritical {
		t.Errorf("онлайн-находка NVD: %+v", f)
	}
	if f, ok := m2["CVE-2030-44444"]; !ok || f.CVSSSource != SourceOSV || *f.CVSSv31 != 7.5 || !strings.Contains(f.Recommendation, "99.0.1") {
		t.Errorf("онлайн-находка OSV: %+v", f)
	}
	// BUG-06: реальные CVE без согласованного/опубликованного CVSS v3.1 сохраняются БЕЗ выдуманной оценки
	for _, id := range []string{"CVE-2030-22222", "CVE-2030-33333", "CVE-2030-55555"} {
		f, ok := m2[id]
		if !ok {
			t.Errorf("%s не должна теряться: реальная CVE без оценки сохраняется", id)
			continue
		}
		if f.CVSSv31 != nil || f.CVSSVector != "" || f.Severity != UnscoredSeverity || !strings.Contains(f.SeverityRationale, "не опубликована") {
			t.Errorf("%s: оценка не должна выдумываться: %+v", id, f)
		}
	}
	if _, ok := m2["NOT-A-CVE"]; ok {
		t.Error("запись без идентификатора CVE не должна попасть в отчёт")
	}
	// BUG-07: онлайн-источник приоритетнее оффлайн-каталога для одной и той же CVE
	if f := m2["CVE-2021-23017"]; f.CVSSSource != SourceNVD || f.CVSSv31 == nil || *f.CVSSv31 != 7.7 {
		t.Errorf("онлайн-запись должна заменить оффлайн: %+v", f)
	}
	n := 0
	for _, f := range res.Findings {
		if f.CVE[0] == "CVE-2021-23017" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("дедупликация (CVE, product, version): %d записей", n)
	}
	if res.Partial {
		t.Errorf("не должно быть partial: %v", res.Limitations)
	}
}

func TestOnlineOpenSSHCPEUsesUpdateField(t *testing.T) {
	m := newMock(t)
	Analyze(context.Background(), repWith(svc(22, "ssh", "OpenSSH 9.2p1", "")), m.opts(nil))
	reqs := m.all()
	if len(reqs) != 1 || !strings.Contains(reqs[0], "cpeName=cpe%3A2.3%3Aa%3Aopenbsd%3Aopenssh%3A9.2%3Ap1%3A") {
		t.Errorf("CPE для OpenSSH 9.2p1: %v", reqs)
	}
}

func TestOnlineCacheAvoidsSecondRequest(t *testing.T) {
	m := newMock(t)
	cache := filepath.Join(t.TempDir(), "sub", "cve-cache.json")
	rep := repWith(svc(80, "http", "nginx/1.18.0", ""))
	o := m.opts(func(o *Options) { o.CachePath = cache })
	r1 := Analyze(context.Background(), rep, o)
	n1 := len(m.all())
	if n1 != 1 {
		t.Fatalf("первый прогон: %d запросов", n1)
	}
	if _, err := os.Stat(cache); err != nil {
		t.Fatalf("файл кэша не создан: %v", err)
	}
	b, _ := os.ReadFile(cache)
	if strings.Contains(strings.ToLower(string(b)), "example") || strings.Contains(string(b), "http://") && strings.Contains(string(b), "app.") {
		t.Errorf("в кэше есть данные цели: %s", b)
	}
	var parsed struct{ Items map[string]json.RawMessage }
	if json.Unmarshal(b, &parsed) != nil || len(parsed.Items) != 1 {
		t.Errorf("формат кэша: %s", b)
	}
	// второй прогон — из кэша (даже если сервер теперь падает)
	m.mu.Lock()
	m.fail = true
	m.mu.Unlock()
	r2 := Analyze(context.Background(), rep, o)
	if len(m.all()) != n1 {
		t.Errorf("второй прогон обратился в сеть: %d запросов", len(m.all()))
	}
	if r2.Partial || len(r2.Findings) != len(r1.Findings) {
		t.Errorf("результат из кэша отличается: %d vs %d, partial=%v", len(r2.Findings), len(r1.Findings), r2.Partial)
	}
	// протухшая запись -> новый запрос
	o.CacheTTL = time.Nanosecond
	time.Sleep(2 * time.Millisecond)
	Analyze(context.Background(), rep, o)
	if len(m.all()) != n1+1 {
		t.Errorf("протухший кэш должен приводить к запросу: %d", len(m.all()))
	}
}

func TestOnlineErrorFallsBackToOffline(t *testing.T) {
	m := newMock(t)
	m.fail = true
	rep := repWith(svc(80, "http", "nginx/1.18.0", ""))
	res := Analyze(context.Background(), rep, m.opts(nil))
	if !res.Partial {
		t.Error("ожидался Partial при ошибке API")
	}
	if _, ok := cveIDs(res.Findings)["CVE-2021-23017"]; !ok {
		t.Error("при ошибке API оффлайн-каталог должен сработать")
	}
	joined := strings.Join(res.Limitations, "|")
	if !strings.Contains(joined, "онлайн-источник CVE недоступен") || !strings.Contains(joined, "HTTP 500") {
		t.Errorf("нет Limitation об откате: %v", res.Limitations)
	}
}

func TestOnlineTimeoutFallsBackToOffline(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	rep := repWith(svc(80, "http", "nginx/1.18.0", ""))
	start := time.Now()
	res := Analyze(context.Background(), rep, Options{Enabled: true, Online: true, NVDBase: slow.URL, OSVBase: slow.URL, NVDInterval: -1, RequestTimeout: 150 * time.Millisecond})
	if time.Since(start) > 2*time.Second {
		t.Errorf("таймаут не сработал: %v", time.Since(start))
	}
	if !res.Partial || len(res.Findings) == 0 {
		t.Errorf("partial=%v findings=%d", res.Partial, len(res.Findings))
	}
}

func TestOnlineUnreachableServer(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // порт закрыт
	rep := repWith(svc(80, "http", "nginx/1.18.0", ""))
	res := Analyze(context.Background(), rep, Options{Enabled: true, Online: true, NVDBase: url, OSVBase: url, NVDInterval: -1, RequestTimeout: time.Second})
	if !res.Partial || len(res.Findings) == 0 {
		t.Errorf("partial=%v findings=%d", res.Partial, len(res.Findings))
	}
	if strings.Contains(strings.Join(res.Limitations, "|"), "app.example") {
		t.Error("в Limitation нет места данным цели")
	}
}

func TestOnlineSkipsUnknownVersionsAndOfflineOnlyMakesNoRequests(t *testing.T) {
	m := newMock(t)
	res := Analyze(context.Background(), repWith(svc(80, "http", "unknown", "Server: nginx")), m.opts(nil))
	if len(m.all()) != 0 || len(res.Findings) != 0 {
		t.Errorf("без версии онлайн-запросов быть не должно: %v", m.all())
	}
	o := m.opts(func(o *Options) { o.Online = false })
	Analyze(context.Background(), repWith(svc(80, "http", "nginx/1.18.0", "")), o)
	if len(m.all()) != 0 {
		t.Error("при Online=false сетевых запросов быть не должно")
	}
}

func TestOnlineRedirectsNotFollowed(t *testing.T) {
	var hits int
	var mu sync.Mutex
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { mu.Lock(); hits++; mu.Unlock() }))
	defer other.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) }))
	defer redir.Close()
	res := Analyze(context.Background(), repWith(svc(80, "http", "nginx/1.18.0", "")),
		Options{Enabled: true, Online: true, NVDBase: redir.URL, OSVBase: redir.URL, NVDInterval: -1})
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 || !res.Partial {
		t.Errorf("редирект не должен выполняться: hits=%d partial=%v", hits, res.Partial)
	}
}

// BUG-06: CVSS v3.1, опубликованный как 0.0, не отбрасывает CVE; критичность по шкале CVSS = «Инфо», оценка 0.0 как опубликованная.
func TestOnlineZeroScoreKeepsCVE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"vulnerabilities":[{"cve":{"id":"CVE-2031-00001","descriptions":[{"lang":"en","value":"zero"}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":0.0,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}}]}}}]}`)
	}))
	defer srv.Close()
	res := Analyze(context.Background(), repWith(svc(80, "http", "nginx/1.18.0", "Server: nginx/1.18.0")),
		Options{Enabled: true, Online: true, NVDBase: srv.URL, OSVBase: srv.URL, NVDInterval: -1, RequestTimeout: 2 * time.Second})
	f, ok := cveIDs(res.Findings)["CVE-2031-00001"]
	if !ok {
		t.Fatalf("CVE с опубликованным 0.0 потеряна: %v", res.Limitations)
	}
	if f.CVSSv31 == nil || *f.CVSSv31 != 0 || f.Severity != model.SeverityInfo || !strings.Contains(f.SeverityRationale, "0.0") {
		t.Errorf("0.0: %+v", f)
	}
}

// BUG-07: если онлайн-источник доступен, но не вернул CVE из оффлайн-каталога — она сохраняется с пометкой в ограничениях;
// при сбое онлайн-источника используется только оффлайн-каталог (partial).
func TestOnlinePolicyOfflineOnlyAndFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"vulnerabilities":[]}`)
	}))
	defer srv.Close()
	rep := repWith(svc(80, "http", "nginx/1.18.0", "Server: nginx/1.18.0"))
	res := Analyze(context.Background(), rep, Options{Enabled: true, Online: true, NVDBase: srv.URL, OSVBase: srv.URL, NVDInterval: -1, RequestTimeout: 2 * time.Second})
	if _, ok := cveIDs(res.Findings)["CVE-2021-23017"]; !ok {
		t.Error("оффлайн-CVE пропала при пустом ответе онлайн-источника")
	}
	if !strings.Contains(strings.Join(res.Limitations, "\n"), "только из оффлайн-каталога") {
		t.Errorf("нет пометки об оффлайн-only CVE: %v", res.Limitations)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 500) }))
	defer bad.Close()
	res2 := Analyze(context.Background(), rep, Options{Enabled: true, Online: true, NVDBase: bad.URL, OSVBase: bad.URL, NVDInterval: -1, RequestTimeout: 2 * time.Second})
	if !res2.Partial || len(res2.Findings) == 0 {
		t.Errorf("при сбое онлайн: partial=%v, находок %d", res2.Partial, len(res2.Findings))
	}
}
