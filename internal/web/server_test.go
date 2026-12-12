package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Все тесты — только на локальных httptest-моках (127.0.0.1) и синтетических данных.

func fastTarget(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<html><head><title>synthetic</title></head><body>ok</body></html>")
	}))
	t.Cleanup(srv.Close)
	return srv
}

// slowTarget держит запросы до отмены контекста запроса (или release), чтобы запуск оставался активным.
func slowTarget(t *testing.T) *httptest.Server {
	t.Helper()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		case <-time.After(20 * time.Second):
		}
	}))
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }); srv.Close() })
	return srv
}

type env struct {
	t   *testing.T
	m   *RunManager
	srv *httptest.Server
	dir string
}

func newEnv(t *testing.T, dir string, so ServerOptions) *env {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}
	m, err := NewRunManager(ManagerOptions{OutDir: dir, RequestTimeout: 3 * time.Second, CAFile: "/secret/path/corp-ca.pem"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewHandler(m, so))
	t.Cleanup(func() { m.Shutdown(ctxTimeout(5 * time.Second)); srv.Close() })
	return &env{t: t, m: m, srv: srv, dir: dir}
}

func (e *env) do(method, path string, body io.Reader, ctype string) (*http.Response, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, body)
	if err != nil {
		e.t.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if method == http.MethodPost {
		req.Header.Set("X-Audit-UI", "1")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func (e *env) postJSON(v any) (*http.Response, []byte) {
	b, _ := json.Marshal(v)
	return e.do(http.MethodPost, "/api/runs", bytes.NewReader(b), "application/json")
}

func (e *env) postMultipart(fields map[string]string, fileName, fileData string) (*http.Response, []byte) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	if fileName != "" {
		fw, _ := mw.CreateFormFile("file", fileName)
		_, _ = fw.Write([]byte(fileData))
	}
	_ = mw.Close()
	return e.do(http.MethodPost, "/api/runs", &buf, mw.FormDataContentType())
}

type runResp struct {
	Run
	Active  bool            `json:"active"`
	Summary json.RawMessage `json:"summary"`
	Error2  string          `json:"error"`
}

func decodeRun(t *testing.T, b []byte) runResp {
	t.Helper()
	var r runResp
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatalf("JSON: %v: %s", err, b)
	}
	return r
}

func (e *env) waitFinal(id string, timeout time.Duration) runResp {
	e.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, b := e.do(http.MethodGet, "/api/runs/"+id, nil, "")
		if resp.StatusCode != 200 {
			e.t.Fatalf("GET run: %d %s", resp.StatusCode, b)
		}
		r := decodeRun(e.t, b)
		if !r.Active && r.Status != StatusQueued && r.Status != StatusRunning {
			return r
		}
		time.Sleep(100 * time.Millisecond)
	}
	e.t.Fatalf("запуск %s не завершился за %v", id, timeout)
	return runResp{}
}

func (e *env) waitRunning(id string) {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if r, ok := e.m.Get(id); ok && r.Status == StatusRunning {
			for _, tp := range r.Targets {
				for _, st := range tp.Modules {
					if st == "running" {
						return
					}
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatal("запуск не перешёл в running")
}

func TestValidateListenAddr(t *testing.T) {
	ok := map[string]string{":8080": "127.0.0.1:8080", "8080": "127.0.0.1:8080", "localhost:9000": "127.0.0.1:9000",
		"127.0.0.1:8080": "127.0.0.1:8080", "[::1]:8080": "[::1]:8080", "127.0.0.2:1": "127.0.0.2:1"}
	for in, want := range ok {
		got, err := ValidateListenAddr(in, false)
		if err != nil || got != want {
			t.Errorf("%q → %q, %v; ожидалось %q", in, got, err, want)
		}
	}
	for _, in := range []string{"0.0.0.0:8080", "[::]:8080", "192.168.1.10:8080", "10.0.0.1:80", "scanner.example.test:8080"} {
		if got, err := ValidateListenAddr(in, false); err == nil {
			t.Errorf("non-loopback %q принят без -web-allow-remote: %q", in, got)
		}
		if _, err := ValidateListenAddr(in, true); err != nil {
			t.Errorf("%q с allowRemote: %v", in, err)
		}
	}
	for _, in := range []string{"", "abc", "127.0.0.1:99999", "127.0.0.1:x"} {
		if _, err := ValidateListenAddr(in, true); err == nil {
			t.Errorf("некорректный %q принят", in)
		}
	}
}

func TestStaticConfigAndSecurityHeaders(t *testing.T) {
	e := newEnv(t, "", ServerOptions{})
	for path, ct := range map[string]string{"/": "text/html", "/static/app.js": "text/javascript", "/static/app.css": "text/css"} {
		resp, b := e.do(http.MethodGet, path, nil, "")
		if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), ct) || len(b) == 0 {
			t.Errorf("%s: %d %s", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		h := resp.Header
		if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" ||
			h.Get("Referrer-Policy") != "no-referrer" || !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'self'") {
			t.Errorf("%s: нет заголовков безопасности: %v", path, h)
		}
	}
	resp, b := e.do(http.MethodGet, "/", nil, "")
	if resp.StatusCode == 200 && (strings.Contains(string(b), "http://cdn") || strings.Contains(string(b), "https://cdn")) {
		t.Error("UI не должен ссылаться на CDN")
	}
	resp, b = e.do(http.MethodGet, "/api/config", nil, "")
	var c ConfigInfo
	if resp.StatusCode != 200 || json.Unmarshal(b, &c) != nil {
		t.Fatalf("config: %d %s", resp.StatusCode, b)
	}
	if c.MaxRPS != 2 || c.DefaultRPS != 2 || len(c.Checks) < 6 || c.CAFile != "corp-ca.pem" || strings.Contains(string(b), "/secret/") {
		t.Errorf("config: %+v", c)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("API без Cache-Control: no-store")
	}
	resp, _ = e.do(http.MethodGet, "/static/../manager.go", nil, "")
	if resp.StatusCode != 400 && resp.StatusCode != 404 {
		t.Errorf("static traversal: %d", resp.StatusCode)
	}
}

func TestHostHeaderAndCSRFGuards(t *testing.T) {
	e := newEnv(t, "", ServerOptions{})
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/runs", nil)
	req.Host = "attacker.example.test"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("чужой Host: %d, ожидался 403 (DNS rebinding)", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, e.srv.URL+"/api/runs", strings.NewReader(`{"urls":"http://127.0.0.1:1/"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("POST без X-Audit-UI: %d, ожидался 403", resp.StatusCode)
	}
}

func TestCreateRunValidation(t *testing.T) {
	e := newEnv(t, "", ServerOptions{})
	tgt := fastTarget(t)
	cases := []map[string]any{
		{"urls": tgt.URL, "rps": 2.5},
		{"urls": tgt.URL, "rps": 3},
		{"urls": tgt.URL, "rps": 0},
		{"urls": tgt.URL, "rps": -1},
		{"urls": tgt.URL, "ports": "70000"},
		{"urls": tgt.URL, "checks": []string{"nmap_full"}},
		{"urls": tgt.URL, "module_timeout_sec": 100000},
		{"urls": tgt.URL, "ca_file": "/etc/ssl/private/key.pem"},
		{"urls": "ftp://127.0.0.1/\nfile:///etc/passwd\nhttp://user:pass@127.0.0.1/"},
		{"urls": "http://169.254.169.254/latest/meta-data/"},
		{"urls": tgt.URL, "cve": false, "cve_online": true},
		{"urls": ""},
	}
	for _, c := range cases {
		resp, b := e.postJSON(c)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%v: %d %s, ожидался 400", c, resp.StatusCode, b)
		}
	}
	resp, b := e.postJSON(map[string]any{"urls": tgt.URL, "ca_file": "x.pem"})
	if !strings.Contains(string(b), "-ca-file") {
		t.Errorf("ca_file из браузера: %d %s", resp.StatusCode, b)
	}
	resp, b = e.postMultipart(map[string]string{"urls": tgt.URL, "rps": "2.01"}, "", "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("multipart rps=2.01: %d %s", resp.StatusCode, b)
	}
	resp, _ = e.postMultipart(map[string]string{"ca_file": "/tmp/ca.pem"}, "t.txt", tgt.URL)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("multipart ca_file: %d", resp.StatusCode)
	}
	resp, _ = e.postMultipart(nil, "targets.exe", tgt.URL)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("файл .exe: %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPost, "/api/runs", strings.NewReader("urls="+tgt.URL), "application/x-www-form-urlencoded")
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("urlencoded: %d", resp.StatusCode)
	}
	if e.m.ActiveID() != "" || len(e.m.List()) != 0 {
		t.Error("отклонённые запросы не должны создавать запусков")
	}
}

func TestBodyLimit(t *testing.T) {
	e := newEnv(t, "", ServerOptions{MaxBodyBytes: 1024})
	resp, _ := e.postJSON(map[string]any{"urls": strings.Repeat("http://127.0.0.1:1/\n", 200)})
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("большое тело: %d, ожидался 413", resp.StatusCode)
	}
}

// Полный цикл: JSON-создание → прогресс → загрузка summary и <slug> во всех трёх форматах.
func TestFullCycleJSONAndDownloads(t *testing.T) {
	e := newEnv(t, "", ServerOptions{})
	tgt := fastTarget(t)
	resp, b := e.postJSON(map[string]any{"urls": tgt.URL + "/", "rps": 2, "checks": []string{"http_baseline"}, "module_timeout_sec": 20})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("создание: %d %s", resp.StatusCode, b)
	}
	created := decodeRun(t, b)
	if !runIDRe.MatchString(created.ID) || created.Total != 1 || created.Params.RPS != 2 {
		t.Fatalf("создан: %+v", created.Run)
	}
	r := e.waitFinal(created.ID, 60*time.Second)
	if r.Status != StatusDone || r.Done != 1 || r.Total != 1 || len(r.Targets) != 1 {
		t.Fatalf("итог: %+v", r.Run)
	}
	tp := r.Targets[0]
	if tp.Status == "pending" || tp.Status == "running" || tp.Modules["http_baseline"] == "" || tp.Modules["http_baseline"] == "running" {
		t.Errorf("прогресс цели: %+v", tp)
	}
	if tp.Modules["cve_lookup"] == "" {
		t.Errorf("нет статуса стадии cve_lookup: %+v", tp.Modules)
	}
	if len(r.Events) < 3 || len(r.Summary) == 0 {
		t.Errorf("события/сводка: %d событий, summary=%d байт", len(r.Events), len(r.Summary))
	}
	var sum struct {
		TotalTargets int `json:"total_targets"`
	}
	if json.Unmarshal(r.Summary, &sum) != nil || sum.TotalTargets != 1 {
		t.Errorf("summary: %s", r.Summary)
	}
	for _, stem := range []string{"summary", tp.Slug} {
		for ext, ct := range map[string]string{"html": "text/html", "json": "application/json", "md": "text/markdown"} {
			name := stem + "." + ext
			resp, b := e.do(http.MethodGet, "/api/runs/"+r.ID+"/files/"+name, nil, "")
			if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), ct) || len(b) == 0 {
				t.Errorf("%s: %d %s (%d байт)", name, resp.StatusCode, resp.Header.Get("Content-Type"), len(b))
			}
			if ext == "html" && !strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox") {
				t.Errorf("%s: HTML-отчёт без строгого CSP", name)
			}
			resp, _ = e.do(http.MethodGet, "/api/runs/"+r.ID+"/files/"+name+"?download=1", nil, "")
			if !strings.Contains(resp.Header.Get("Content-Disposition"), "attachment") {
				t.Errorf("%s: нет Content-Disposition при download=1", name)
			}
		}
	}
	// Отчёт цели построен существующим конвейером (http_baseline → cve_lookup): nginx/1.18.0 из заголовка Server.
	_, rb := e.do(http.MethodGet, "/api/runs/"+r.ID+"/files/"+tp.Slug+".json", nil, "")
	if !strings.Contains(string(rb), "CVE-2021-23017") {
		t.Errorf("в отчёте цели нет CVE для nginx/1.18.0 из синтетического мока")
	}
	// Файлы лежат в -out/runs/<run_id>/
	if _, err := os.Stat(filepath.Join(e.dir, "runs", r.ID, "summary.json")); err != nil {
		t.Errorf("отчёты не в runs/<id>: %v", err)
	}
	resp, b = e.do(http.MethodGet, "/api/runs", nil, "")
	if resp.StatusCode != 200 || !strings.Contains(string(b), r.ID) {
		t.Errorf("список запусков: %d %s", resp.StatusCode, b)
	}
}

func TestCreateRunMultipartTXTAndCSV(t *testing.T) {
	e := newEnv(t, "", ServerOptions{})
	tgt := fastTarget(t)
	txt := "# комментарий\n" + tgt.URL + "/\nне-url\n"
	resp, b := e.postMultipart(map[string]string{"rps": "2", "checks": "http_baseline", "cve": "true"}, "targets.txt", txt)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("TXT: %d %s", resp.StatusCode, b)
	}
	r1 := decodeRun(t, b)
	if r1.Total != 1 || len(r1.LoadErrors) != 1 || !strings.Contains(r1.Params.Source, "targets.txt") {
		t.Errorf("TXT: total=%d loadErrors=%v source=%q", r1.Total, r1.LoadErrors, r1.Params.Source)
	}
	if f := e.waitFinal(r1.ID, 60*time.Second); f.Status != StatusDone {
		t.Fatalf("TXT: статус %s", f.Status)
	}
	port := tgt.Listener.Addr().(interface{ String() string }).String()
	port = port[strings.LastIndex(port, ":")+1:]
	csv := "url,ports\n" + tgt.URL + "/," + port + "\n"
	resp, b = e.postMultipart(map[string]string{"checks": "http_baseline", "cve": "false"}, "targets.csv", csv)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("CSV: %d %s", resp.StatusCode, b)
	}
	r2 := decodeRun(t, b)
	if r2.Total != 1 || r2.Params.CVE {
		t.Errorf("CSV: %+v", r2.Run)
	}
	f := e.waitFinal(r2.ID, 60*time.Second)
	if f.Status != StatusDone {
		t.Fatalf("CSV: статус %s", f.Status)
	}
	if _, ok := f.Targets[0].Modules["cve_lookup"]; ok {
		t.Error("CVE выключена, но стадия выполнялась")
	}
	// CSV через текстовое поле (format=csv)
	resp, b = e.postJSON(map[string]any{"urls": csv, "format": "csv", "checks": []string{"http_baseline"}})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("CSV в поле: %d %s", resp.StatusCode, b)
	}
	e.waitFinal(decodeRun(t, b).ID, 60*time.Second)
}

func TestParallelRunConflict(t *testing.T) {
	e := newEnv(t, "", ServerOptions{})
	slow := slowTarget(t)
	resp, b := e.postJSON(map[string]any{"urls": slow.URL + "/", "checks": []string{"http_baseline"}, "module_timeout_sec": 30})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("первый запуск: %d %s", resp.StatusCode, b)
	}
	id := decodeRun(t, b).ID
	resp, b = e.postJSON(map[string]any{"urls": fastTarget(t).URL + "/", "checks": []string{"http_baseline"}})
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("параллельный запуск: %d %s, ожидался 409", resp.StatusCode, b)
	}
	resp, _ = e.do(http.MethodPost, "/api/runs/"+id+"/cancel", nil, "")
	if resp.StatusCode != http.StatusAccepted {
		t.Errorf("отмена: %d", resp.StatusCode)
	}
	e.waitFinal(id, 30*time.Second)
}

func TestCancelRun(t *testing.T) {
	e := newEnv(t, "", ServerOptions{})
	slow := slowTarget(t)
	resp, b := e.postJSON(map[string]any{"urls": slow.URL + "/", "checks": []string{"http_baseline"}, "module_timeout_sec": 60})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("запуск: %d %s", resp.StatusCode, b)
	}
	id := decodeRun(t, b).ID
	e.waitRunning(id)
	start := time.Now()
	resp, b = e.do(http.MethodPost, "/api/runs/"+id+"/cancel", nil, "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("cancel: %d %s", resp.StatusCode, b)
	}
	r := e.waitFinal(id, 30*time.Second)
	if r.Status != StatusCanceled || !r.CancelRequested {
		t.Errorf("статус после отмены: %s", r.Status)
	}
	if time.Since(start) > 15*time.Second {
		t.Errorf("отмена заняла %v — CancelFunc не прервал сканирование", time.Since(start))
	}
	if len(r.Summary) == 0 || !strings.Contains(string(r.Summary), "отменён") {
		t.Errorf("частичная сводка после отмены не записана: %s", r.Summary)
	}
	resp, _ = e.do(http.MethodPost, "/api/runs/"+id+"/cancel", nil, "")
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("повторная отмена завершённого: %d, ожидался 409", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodPost, "/api/runs/20990101-000000-deadbeef/cancel", nil, "")
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("отмена несуществующего: %d", resp.StatusCode)
	}
	// после отмены можно запускать снова
	resp, b = e.postJSON(map[string]any{"urls": fastTarget(t).URL + "/", "checks": []string{"http_baseline"}})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("новый запуск после отмены: %d %s", resp.StatusCode, b)
	}
	e.waitFinal(decodeRun(t, b).ID, 60*time.Second)
}

func TestPathTraversal(t *testing.T) {
	e := newEnv(t, "", ServerOptions{})
	resp, b := e.postJSON(map[string]any{"urls": fastTarget(t).URL + "/", "checks": []string{"http_baseline"}})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	id := decodeRun(t, b).ID
	e.waitFinal(id, 60*time.Second)
	// секрет вне каталога запуска — не должен быть доступен
	_ = os.WriteFile(filepath.Join(e.dir, "secret.json"), []byte(`{"token":"synthetic"}`), 0o600)
	paths := []string{
		"/api/runs/../../etc/passwd/files/x",
		"/api/runs/../../etc/passwd",
		"/api/runs/%2e%2e/files/summary.json",
		"/api/runs/" + id + "/files/..%2f..%2fsecret.json",
		"/api/runs/" + id + "/files/%2e%2e%2fsecret.json",
		"/api/runs/" + id + "/files/..%5csecret.json",
		"/api/runs/" + id + "/files/run.json",
		"/api/runs/" + id + "/files/summary.txt",
		"/api/runs/" + id + "/files/summary",
		"/api/runs/" + id + "/files/http_evil_80.html",
		"/api/runs/" + id + "/files/.summary.json",
		"/api/runs/bad.id/files/summary.json",
		"/api/runs/" + id + "/../../secret.json",
	}
	for _, p := range paths {
		resp, b := e.do(http.MethodGet, p, nil, "")
		if resp.StatusCode != 400 && resp.StatusCode != 404 {
			t.Errorf("%s: %d, ожидался 400/404", p, resp.StatusCode)
		}
		if strings.Contains(string(b), "synthetic") || strings.Contains(string(b), "root:") {
			t.Errorf("%s: утечка содержимого файла", p)
		}
	}
	// прямые проверки FilePath
	for _, n := range []string{"../secret.json", "..\\secret.json", "summary.json/../../x.json", "/etc/passwd"} {
		if _, err := e.m.FilePath(id, n); err == nil {
			t.Errorf("FilePath(%q) принят", n)
		}
	}
	if _, err := e.m.FilePath("../"+id, "summary.json"); err == nil {
		t.Error("FilePath с run_id ../ принят")
	}
}

func TestHistorySurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	e := newEnv(t, dir, ServerOptions{})
	resp, b := e.postJSON(map[string]any{"urls": fastTarget(t).URL + "/", "checks": []string{"http_baseline"}})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	id := decodeRun(t, b).ID
	done := e.waitFinal(id, 60*time.Second)
	// «оборванный» запуск: run.json со статусом running (сервер упал)
	stale := filepath.Join(dir, "runs", "20200101-000000-0badc0de")
	_ = os.MkdirAll(stale, 0o755)
	_ = os.WriteFile(filepath.Join(stale, runFile), []byte(`{"id":"20200101-000000-0badc0de","status":"running","total":1}`), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "runs", "bad.name"), 0o755)

	e2 := newEnv(t, dir, ServerOptions{})
	list := e2.m.List()
	found := map[string]string{}
	for _, it := range list {
		found[it.ID] = it.Status
	}
	if found[id] != StatusDone {
		t.Errorf("после перезапуска нет запуска %s: %v", id, found)
	}
	if found["20200101-000000-0badc0de"] != StatusInterrupted {
		t.Errorf("оборванный запуск должен стать interrupted: %v", found)
	}
	if _, ok := found["bad.name"]; ok {
		t.Error("каталог с недопустимым именем попал в историю")
	}
	resp, b = e2.do(http.MethodGet, "/api/runs/"+id, nil, "")
	r := decodeRun(t, b)
	if resp.StatusCode != 200 || len(r.Summary) == 0 || r.Done != done.Done || len(r.Targets) != 1 {
		t.Fatalf("история: %d %+v", resp.StatusCode, r.Run)
	}
	resp, _ = e2.do(http.MethodGet, "/api/runs/"+id+"/files/"+r.Targets[0].Slug+".json", nil, "")
	if resp.StatusCode != 200 {
		t.Errorf("отчёт цели после перезапуска: %d", resp.StatusCode)
	}
}
