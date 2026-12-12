package orchestrator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"rusal-web-audit/internal/checks"
	"rusal-web-audit/internal/cve"
	"rusal-web-audit/internal/model"
)

func cveCfg(o cve.Options) Config {
	reg := checks.NewRegistry()
	reg.MustRegister(checks.HTTPBaseline{})
	return Config{Registry: reg, RequestTimeout: 2 * time.Second, RPS: 2, CVE: o}
}

func serverHeader(h string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h != "" {
			w.Header().Set("Server", h)
		}
	}))
}

func cveFindings(rep model.TargetReport) []model.Finding {
	var out []model.Finding
	for _, f := range rep.Findings {
		if f.Module == cve.Module {
			out = append(out, f)
		}
	}
	return out
}

func TestCVEStageNginxWithVersion(t *testing.T) {
	srv := serverHeader("nginx/1.18.0")
	defer srv.Close()
	rep := RunTarget(context.Background(), tgt(t, srv.URL), cveCfg(cve.Options{Enabled: true}))
	fs := cveFindings(rep)
	if len(fs) == 0 {
		t.Fatalf("ожидались CVE-находки для nginx/1.18.0; limitations=%v", rep.Limitations)
	}
	found := false
	for _, f := range fs {
		if f.Status != model.StatusPotential || len(f.CVE) != 1 || f.CVSSv31 == nil || f.CVSSVector == "" || !strings.HasPrefix(f.CVSSSource, cve.SourceOffline) {
			t.Errorf("некорректная CVE-находка: %+v", f)
		}
		if f.CVE[0] == "CVE-2021-23017" {
			found = true
			if *f.CVSSv31 != 7.7 || f.Severity != model.SeverityHigh {
				t.Errorf("CVE-2021-23017: %v %s", *f.CVSSv31, f.Severity)
			}
		}
	}
	if !found {
		t.Error("нет CVE-2021-23017")
	}
	// T3: CVSS только у находок с CVE
	for _, f := range rep.Findings {
		if f.CVSSv31 != nil && len(f.CVE) == 0 {
			t.Errorf("CVSS у находки без CVE: %s", f.Title)
		}
		if len(f.CVE) == 0 && f.CVSSVector != "" {
			t.Errorf("вектор у находки без CVE: %s", f.Title)
		}
	}
	// стадия видна в отчёте
	has := false
	for _, n := range rep.ChecksExecuted {
		has = has || n == cve.Module
	}
	var res *model.CheckResult
	for i := range rep.CheckResults {
		if rep.CheckResults[i].Module == cve.Module {
			res = &rep.CheckResults[i]
		}
	}
	if !has || res == nil || res.Status != model.CheckOK || len(res.Findings) != len(fs) {
		t.Errorf("стадия cve_lookup не отражена: executed=%v res=%+v", rep.ChecksExecuted, res)
	}
	if rep.Status != model.TargetOK {
		t.Errorf("статус цели %s, limitations=%v", rep.Status, rep.Limitations)
	}
	// сериализация
	b, err := json.Marshal(rep)
	if err != nil || !strings.Contains(string(b), "\"cvss_vector\":\"CVSS:3.1/") || !strings.Contains(string(b), "\"category\":\"cve\"") {
		t.Errorf("JSON не содержит cvss_vector/category: %v", err)
	}
	// счётчики сводки учитывают CVE-находки
	total := 0
	for _, n := range rep.SummaryCounts {
		total += n
	}
	if total != len(rep.Findings) {
		t.Errorf("SummaryCounts=%v, находок %d", rep.SummaryCounts, len(rep.Findings))
	}
}

func TestCVEStageNginxWithoutVersion(t *testing.T) {
	srv := serverHeader("nginx")
	defer srv.Close()
	rep := RunTarget(context.Background(), tgt(t, srv.URL), cveCfg(cve.Options{Enabled: true}))
	if n := len(cveFindings(rep)); n != 0 {
		t.Fatalf("без версии CVE-находок быть не должно, получено %d", n)
	}
	for _, f := range rep.Findings {
		if len(f.CVE) > 0 || f.CVSSv31 != nil {
			t.Errorf("CVE/CVSS без версии: %+v", f)
		}
	}
	found := false
	for _, l := range rep.Limitations {
		if strings.HasPrefix(l, "cve_lookup:") && strings.Contains(l, "неизвестной версией") {
			found = true
		}
	}
	if !found {
		t.Errorf("нет Limitation о пропуске CVE-сопоставления: %v", rep.Limitations)
	}
	if rep.Status != model.TargetOK {
		t.Errorf("пропуск из-за неизвестной версии не должен ухудшать статус цели: %s", rep.Status)
	}
}

func TestCVEStageDisabled(t *testing.T) {
	srv := serverHeader("nginx/1.18.0")
	defer srv.Close()
	rep := RunTarget(context.Background(), tgt(t, srv.URL), cveCfg(cve.Options{}))
	if len(cveFindings(rep)) != 0 {
		t.Error("стадия выключена, находок cve_lookup быть не должно")
	}
	for _, n := range rep.ChecksExecuted {
		if n == cve.Module {
			t.Error("стадия не должна выполняться")
		}
	}
}

func TestCVEStageOnlineFailureFallsBack(t *testing.T) {
	srv := serverHeader("nginx/1.18.0")
	defer srv.Close()
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	rep := RunTarget(context.Background(), tgt(t, srv.URL), cveCfg(cve.Options{
		Enabled: true, Online: true, NVDBase: deadURL, OSVBase: deadURL, NVDInterval: -1, RequestTimeout: time.Second}))
	if len(cveFindings(rep)) == 0 {
		t.Fatal("оффлайн-каталог должен сработать при сбое онлайн-источника")
	}
	if rep.Status != model.TargetPartial {
		t.Errorf("статус %s, ожидался partial", rep.Status)
	}
	ok := false
	for _, l := range rep.Limitations {
		ok = ok || strings.Contains(l, "онлайн-источник CVE недоступен")
	}
	if !ok {
		t.Errorf("нет Limitation: %v", rep.Limitations)
	}
}

func TestCVEStageOnlineDoesNotLeakTarget(t *testing.T) {
	srv := serverHeader("nginx/1.18.0")
	defer srv.Close()
	var seen []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.String()+" "+r.Host+" "+r.UserAgent()+" "+r.Header.Get("Referer"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulnerabilities":[]}`))
	}))
	defer api.Close()
	RunTarget(context.Background(), tgt(t, srv.URL), cveCfg(cve.Options{Enabled: true, Online: true, NVDBase: api.URL, OSVBase: api.URL, NVDInterval: -1}))
	if len(seen) == 0 {
		t.Fatal("ожидался онлайн-запрос")
	}
	targetAddr := strings.TrimPrefix(srv.URL, "http://")
	for _, s := range seen {
		if strings.Contains(s, targetAddr) {
			t.Errorf("в онлайн-запросе адрес цели: %s", s)
		}
	}
}
