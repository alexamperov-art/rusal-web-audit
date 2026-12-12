package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCVE(t *testing.T, server string, extra ...string) (code int, files map[string]string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if server != "" {
			w.Header().Set("Server", server)
		}
	}))
	defer srv.Close()
	out := filepath.Join(t.TempDir(), "out")
	args := append([]string{"-url", srv.URL, "-out", out, "-rps", "2", "-timeout", "2s"}, extra...)
	code = run(args)
	files = map[string]string{}
	entries, _ := os.ReadDir(out)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(out, e.Name()))
		files[e.Name()] = string(b)
	}
	return
}

func pick(files map[string]string, suffix string) string {
	for n, b := range files {
		if strings.HasSuffix(n, suffix) && !strings.HasPrefix(n, "summary") {
			return b
		}
	}
	return ""
}

func TestCLICVEDefaultOnProducesReports(t *testing.T) {
	code, files := runCVE(t, "nginx/1.18.0")
	if code != 0 {
		t.Fatalf("код %d", code)
	}
	js, md, html := pick(files, ".json"), pick(files, ".md"), pick(files, ".html")
	if js == "" || md == "" || html == "" {
		t.Fatalf("нет отчётов: %v", len(files))
	}
	for _, c := range []struct{ name, body string }{
		{"json", js}, {"md", md}, {"html", html},
	} {
		if !strings.Contains(c.body, "CVE-2021-23017") {
			t.Errorf("%s: нет CVE-2021-23017", c.name)
		}
	}
	if !strings.Contains(js, "\"cvss_v31\": 7.7") || !strings.Contains(js, "\"cvss_vector\": \"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:L\"") || !strings.Contains(js, "NVD (offline catalog)") {
		t.Error("json: нет cvss_v31/cvss_vector/cvss_source")
	}
	if !strings.Contains(md, "[CVE-2021-23017](https://nvd.nist.gov/vuln/detail/CVE-2021-23017)") || !strings.Contains(md, "**Вектор CVSS:** CVSS:3.1/") || !strings.Contains(md, "7.7 (NVD (offline catalog))") {
		t.Error("markdown: нет ссылки/вектора/CVSS")
	}
	if !strings.Contains(html, "href=\"https://nvd.nist.gov/vuln/detail/CVE-2021-23017\"") || !strings.Contains(html, "Вектор CVSS") || !strings.Contains(html, "7.7") {
		t.Error("html: нет ссылки/вектора/CVSS")
	}
}

func TestCLICVEDisabled(t *testing.T) {
	code, files := runCVE(t, "nginx/1.18.0", "-cve=false")
	if code != 0 {
		t.Fatalf("код %d", code)
	}
	if js := pick(files, ".json"); strings.Contains(js, "cve_lookup") || strings.Contains(js, "CVE-2021-23017") {
		t.Error("-cve=false: стадия не должна выполняться")
	}
	// -cve-online при -cve=false игнорируется (без сети) и не ломает запуск
	if code, _ := runCVE(t, "nginx/1.18.0", "-cve=false", "-cve-online", "-cve-cache", filepath.Join(t.TempDir(), "c.json")); code != 0 {
		t.Errorf("код %d", code)
	}
}

func TestCLICVENoVersionNoFindings(t *testing.T) {
	code, files := runCVE(t, "nginx")
	if code != 0 {
		t.Fatalf("код %d", code)
	}
	js := pick(files, ".json")
	if strings.Contains(js, "\"cvss_v31\"") || strings.Contains(js, "\"cve\": [") {
		t.Error("без версии не должно быть CVE/CVSS")
	}
	if !strings.Contains(js, "неизвестной версией") {
		t.Error("нет Limitation о пропуске")
	}
}
