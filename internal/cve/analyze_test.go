package cve

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"rusal-web-audit/internal/model"
)

func svc(port int, name, ver, basis string) model.ServiceInfo {
	return model.ServiceInfo{Port: port, Protocol: "tcp", Service: name, Version: ver, Basis: basis, State: "open"}
}

func repWith(services ...model.ServiceInfo) model.TargetReport {
	return model.TargetReport{
		Target:   model.Target{RawURL: "http://app.example.test", NormalizedURL: "http://app.example.test/", Host: "app.example.test", TargetPort: 80, Scheme: "http"},
		Services: services,
	}
}

func cveIDs(fs []model.Finding) map[string]model.Finding {
	m := map[string]model.Finding{}
	for _, f := range fs {
		m[f.CVE[0]] = f
	}
	return m
}

func TestCollectFromServicesAndFindings(t *testing.T) {
	rep := repWith(
		svc(80, "http", "nginx/1.18.0", "HTTP-заголовок Server: nginx/1.18.0"),
		svc(22, "ssh", "OpenSSH 8.9p1", "TCP banner: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"),
		svc(3306, "mariadb", "5.5.5-10.11.6-MariaDB", "handshake"),
		svc(5432, "postgresql", "unknown", "порт 5432"),
		svc(21, "ftp", "vsFTPd 3.0.5", "banner"), // продукт вне покрытия — не «неизвестная версия»
	)
	rep.Findings = []model.Finding{
		{Component: "PHP", Version: "7.4.3", Module: "http_baseline", Port: 80},
		{Component: "AspNet", Version: "4.0.30319", Module: "http_baseline", Port: 80},
		{Component: "Server", Version: "", Module: "http_baseline"},
	}
	col := Collect(rep)
	cands, unknown := col.Cands, col.Unknown
	got := map[string]string{}
	for _, c := range cands {
		got[c.Product] = c.Version
	}
	want := map[string]string{"nginx": "1.18.0", "openssh": "8.9p1", "mariadb": "10.11.6-MariaDB", "php": "7.4.3", "asp.net": "4.0.30319"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q want %q (все: %v)", k, got[k], v, got)
		}
	}
	if len(unknown) != 1 || unknown[0] != "5432/postgresql" {
		t.Errorf("unknown=%v", unknown)
	}
}

func TestCollectMultiHeaderAndDedup(t *testing.T) {
	rep := repWith(
		svc(80, "http", "Werkzeug/2.0.3 Python/3.9.2", ""),
		svc(8080, "http", "Werkzeug/2.0.3 Python/3.9.2", ""),
		svc(443, "https", "Apache/2.4.41 (Ubuntu)", ""),
		svc(8443, "https", "Apache-Coyote/1.1", ""),
		svc(8081, "http", "Microsoft-IIS/10.0", ""),
	)
	cands := Collect(rep).Cands
	count := map[string]int{}
	perPort := map[string]int{}
	for _, c := range cands {
		count[c.Product+"="+c.Version]++
		perPort[fmt.Sprintf("%s=%s@%d", c.Product, c.Version, c.Port)]++
	}
	for k, n := range perPort {
		if n != 1 {
			t.Errorf("%s дублируется на одном порту: %d", k, n)
		}
	}
	// шаг 6.2: одинаковая версия на разных портах — отдельные кандидаты (80 и 8080)
	if count["werkzeug=2.0.3"] != 2 || count["python=3.9.2"] != 2 {
		t.Errorf("werkzeug/python должны быть на портах 80 и 8080: %v", count)
	}
	for _, k := range []string{"apache_http_server=2.4.41", "iis=10.0"} {
		if count[k] != 1 {
			t.Errorf("%s встречается %d раз (все: %v)", k, count[k], count)
		}
	}
	for k := range count {
		if strings.HasPrefix(k, "tomcat") || strings.Contains(k, "1.1") {
			t.Errorf("Apache-Coyote не должен давать кандидата: %s", k)
		}
	}
}

func TestAnalyzeNginx1180(t *testing.T) {
	rep := repWith(svc(80, "http", "nginx/1.18.0", "HTTP-заголовок Server: nginx/1.18.0"))
	res := Analyze(context.Background(), rep, Options{Enabled: true})
	if len(res.Findings) == 0 {
		t.Fatal("для nginx 1.18.0 ожидались CVE-находки")
	}
	m := cveIDs(res.Findings)
	f, ok := m["CVE-2021-23017"]
	if !ok {
		t.Fatalf("нет CVE-2021-23017: %v", m)
	}
	if f.CVSSv31 == nil || *f.CVSSv31 != 7.7 || f.CVSSVector != "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:L" {
		t.Errorf("CVSS/вектор: %v %q", f.CVSSv31, f.CVSSVector)
	}
	if _, bad := m["CVE-2019-9511"]; bad {
		t.Error("CVE-2019-9511 исправлена в 1.16.1 — 1.18.0 не затронута")
	}
	for _, f := range res.Findings {
		if f.Status != model.StatusPotential {
			t.Errorf("%s: статус %s, ожидался potential", f.CVE[0], f.Status)
		}
		if f.Module != Module || f.Category != "cve" || f.CVSSSource != SourceOffline && !strings.HasPrefix(f.CVSSSource, SourceOffline) {
			t.Errorf("%s: module=%q category=%q source=%q", f.CVE[0], f.Module, f.Category, f.CVSSSource)
		}
		if f.CVSSv31 == nil || f.Severity != SeverityFromCVSS(*f.CVSSv31) {
			t.Errorf("%s: severity %s не соответствует CVSS", f.CVE[0], f.Severity)
		}
		if f.Component != "nginx 1.18.0 (порт 80)" || f.Version != "1.18.0" || f.Port != 80 {
			t.Errorf("%s: component/version/port: %q %q %d", f.CVE[0], f.Component, f.Version, f.Port)
		}
		for _, must := range []string{"nginx/1.18.0", "Затронутый диапазон", "https://nvd.nist.gov/vuln/detail/" + f.CVE[0]} {
			if !strings.Contains(f.Evidence, must) {
				t.Errorf("%s: в Evidence нет %q: %s", f.CVE[0], must, f.Evidence)
			}
		}
		if !strings.Contains(f.Recommendation, "Обновить nginx") || !strings.Contains(f.Recommendation, "бэкпорт") {
			t.Errorf("%s: рекомендация неконкретна: %s", f.CVE[0], f.Recommendation)
		}
		if !strings.HasPrefix(f.ID, "CVE-") {
			t.Errorf("ID: %s", f.ID)
		}
	}
	// отсортировано по убыванию CVSS
	for i := 1; i < len(res.Findings); i++ {
		if *res.Findings[i-1].CVSSv31 < *res.Findings[i].CVSSv31 {
			t.Error("находки не отсортированы по CVSS")
		}
	}
}

func TestAnalyzeSkipsUnknownVersions(t *testing.T) {
	for _, v := range []string{"unknown", "", "n/a", "nginx", "nginx/1"} {
		rep := repWith(svc(80, "http", v, "HTTP-заголовок Server: nginx"))
		res := Analyze(context.Background(), rep, Options{Enabled: true})
		if len(res.Findings) != 0 {
			t.Errorf("версия %q: ожидалось 0 находок, получено %d", v, len(res.Findings))
		}
		if v == "nginx/1" {
			continue // версия «1» — не unknown, но и не пригодна (нет minor): выводов нет
		}
		joined := strings.Join(res.Limitations, "|")
		if !strings.Contains(joined, "неизвестной версией") || !strings.Contains(joined, "80/http") {
			t.Errorf("версия %q: нет Limitation о пропуске: %v", v, res.Limitations)
		}
	}
}

func TestAnalyzeDisabled(t *testing.T) {
	rep := repWith(svc(80, "http", "nginx/1.18.0", ""))
	res := Analyze(context.Background(), rep, Options{})
	if len(res.Findings) != 0 || len(res.Limitations) != 0 {
		t.Error("при Enabled=false стадия ничего не делает")
	}
}

func TestAnalyzeOpenSSH(t *testing.T) {
	rep := repWith(svc(22, "ssh", "OpenSSH 9.2p1", "TCP banner: SSH-2.0-OpenSSH_9.2p1 Debian-2"))
	m := cveIDs(Analyze(context.Background(), rep, Options{Enabled: true}).Findings)
	for _, want := range []string{"CVE-2024-6387", "CVE-2023-48795", "CVE-2023-51385", "CVE-2023-38408"} {
		if _, ok := m[want]; !ok {
			t.Errorf("OpenSSH 9.2p1: нет %s", want)
		}
	}
	for _, not := range []string{"CVE-2021-41617", "CVE-2020-15778", "CVE-2018-15473", "CVE-2025-26466"} {
		if _, ok := m[not]; ok {
			t.Errorf("OpenSSH 9.2p1 не затронут %s", not)
		}
	}
	rep = repWith(svc(22, "ssh", "OpenSSH 9.8p1", ""))
	m = cveIDs(Analyze(context.Background(), rep, Options{Enabled: true}).Findings)
	if _, ok := m["CVE-2024-6387"]; ok {
		t.Error("9.8p1 исправлена")
	}
	if _, ok := m["CVE-2025-26466"]; !ok {
		t.Error("9.8p1 < 9.9p2: CVE-2025-26466 затрагивает")
	}
}

// Шаг 6.2: дедупликация по (CVE, product, version, port) — находка с порта 80 из services и из http_baseline
// схлопывается, а порт 8080 даёт отдельную находку со своим Port.
func TestAnalyzeDedupByCVEProductVersion(t *testing.T) {
	rep := repWith(
		svc(80, "http", "nginx/1.18.0", ""),
		svc(8080, "http", "nginx/1.18.0", ""),
	)
	rep.Findings = []model.Finding{{Component: "nginx", Version: "1.18.0", Module: "http_baseline", Port: 80}}
	res := Analyze(context.Background(), rep, Options{Enabled: true})
	seen := map[string]bool{}
	for _, f := range res.Findings {
		k := f.CVE[0]
		if seen[k] {
			t.Errorf("дубль %s (порт %d)", k, f.Port)
		}
		seen[k] = true
		if f.Port != 80 || !strings.Contains(f.Component, "порты 80, 8080") {
			t.Errorf("%s: ожидалась одна находка с портами 80, 8080 и основным портом 80: %q port=%d", k, f.Component, f.Port)
		}
	}
	if !seen["CVE-2021-23017"] {
		t.Errorf("нет CVE-2021-23017: %v", seen)
	}
	// разные версии одного продукта — разные находки
	rep = repWith(svc(80, "http", "nginx/1.18.0", ""), svc(8080, "http", "nginx/1.14.0", ""))
	m := map[string]int{}
	for _, f := range Analyze(context.Background(), rep, Options{Enabled: true}).Findings {
		m[f.CVE[0]]++
	}
	if m["CVE-2021-23017"] != 2 {
		t.Errorf("две версии -> две находки CVE-2021-23017, получено %d", m["CVE-2021-23017"])
	}
}

func TestAnalyzeNoCVSSWithoutCVE(t *testing.T) {
	rep := repWith(svc(80, "http", "Apache/2.4.49 (Unix)", ""), svc(3306, "mysql", "8.0.36", ""), svc(6379, "redis", "7.2.3", ""))
	res := Analyze(context.Background(), rep, Options{Enabled: true})
	if len(res.Findings) == 0 {
		t.Fatal("ожидались находки")
	}
	for _, f := range res.Findings {
		if len(f.CVE) != 1 || f.CVSSv31 == nil || *f.CVSSv31 <= 0 || f.CVSSVector == "" {
			t.Errorf("находка без полного набора CVE/CVSS: %+v", f)
		}
	}
	m := cveIDs(res.Findings)
	if f := m["CVE-2021-41773"]; f.CVSSv31 == nil || *f.CVSSv31 != 9.8 || f.Severity != model.SeverityCritical {
		t.Errorf("Apache 2.4.49: CVE-2021-41773 должна быть critical 9.8: %+v", f.CVSSv31)
	}
	if _, ok := m["CVE-2024-21047"]; !ok {
		t.Error("MySQL 8.0.36: нет CVE-2024-21047")
	}
	if _, ok := m["CVE-2023-41056"]; !ok {
		t.Error("Redis 7.2.3: нет CVE-2023-41056")
	}
}

func TestCollectUsesAllProductsFromBasis(t *testing.T) {
	rep := repWith(svc(80, "http", "Werkzeug/2.0.3", "HTTP-заголовок Server: Werkzeug/2.0.3 Python/3.9.2"))
	col := Collect(rep)
	cands, unknown := col.Cands, col.Unknown
	got := map[string]string{}
	for _, c := range cands {
		got[c.Product] = c.Version
	}
	if got["werkzeug"] != "2.0.3" || got["python"] != "3.9.2" || len(unknown) != 0 {
		t.Errorf("кандидаты: %v unknown=%v", got, unknown)
	}
	m := cveIDs(Analyze(context.Background(), rep, Options{Enabled: true}).Findings)
	if _, ok := m["CVE-2021-3177"]; ok {
		t.Error("Python 3.9.2: CVE-2021-3177 исправлена в 3.9.2")
	}
	if _, ok := m["CVE-2023-24329"]; !ok {
		t.Error("Python 3.9.2 затронут CVE-2023-24329 (<3.9.17)")
	}
	if _, ok := m["CVE-2023-25577"]; !ok {
		t.Error("Werkzeug 2.0.3 затронут CVE-2023-25577 (<2.2.3)")
	}
}
