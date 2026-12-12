package cve

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
)

// Регрессионные тесты шага 6.2 (независимое ревью internal/cve). Только синтетические данные и httptest-моки.

func limitsText(r Result) string { return strings.Join(r.Limitations, "\n") }

// №1 (P1, пересмотрено в шаге 9): одинаковая версия на разных портах — ОДНА находка на (product, version, CVE)
// с перечислением всех портов и свидетельств; онлайн-запрос по (product, version) выполняется один раз за анализ.
func TestStep62_PerPortFindingsAndSingleOnlineLookup(t *testing.T) {
	m := newMock(t)
	rep := repWith(svc(80, "http", "nginx/1.18.0", ""), svc(8443, "https", "nginx/1.18.0", ""))
	res := Analyze(context.Background(), rep, m.opts(func(o *Options) { o.CachePath = filepath.Join(t.TempDir(), "c.json") }))
	var got []model.Finding
	online := 0
	for _, f := range res.Findings {
		switch f.CVE[0] {
		case "CVE-2021-23017":
			got = append(got, f)
		case "CVE-2030-11111":
			online++
			if !strings.Contains(f.Component, "порты 80, 8443") {
				t.Errorf("онлайн-находка должна перечислять оба порта: %q", f.Component)
			}
		}
	}
	if len(got) != 1 {
		t.Fatalf("ожидалась одна находка CVE-2021-23017 на оба порта, получено %d", len(got))
	}
	if online != 1 {
		t.Errorf("онлайн-находка CVE-2030-11111: %d, ожидалась 1", online)
	}
	f := got[0]
	if f.Port != 80 || f.Component != "nginx 1.18.0 (порты 80, 8443)" {
		t.Errorf("Port/Component: %d %q", f.Port, f.Component)
	}
	if !strings.Contains(f.Evidence, "служба 80/") || !strings.Contains(f.Evidence, "служба 8443/") {
		t.Errorf("в свидетельстве должны быть оба порта:\n%s", f.Evidence)
	}
	nvd := 0
	for _, r := range m.all() {
		if strings.Contains(r, "/rest/json/cves/2.0") {
			nvd++
		}
	}
	if nvd != 1 {
		t.Errorf("онлайн-запрос NVD для (nginx, 1.18.0) выполнен %d раз, ожидался 1", nvd)
	}
}

// №2 (P1): неполная версия не считается .0; неоднозначная граница → без вывода + Limitation;
// однозначное покрытие всей ветки → находка.
func TestStep62_IncompleteVersionIsBranch(t *testing.T) {
	v120 := mustV(t, "1.20")
	if st, _ := MatchBranch("nginx", v120, []string{">=0.6.18 <1.20.1"}); st != BranchAmbiguous {
		t.Errorf("1.20 vs <1.20.1: %v, ожидалась неоднозначность", st)
	}
	if st, _ := MatchBranch("nginx", mustV(t, "1.18"), []string{">=0.6.18 <1.20.1"}); st != BranchAll {
		t.Errorf("1.18 vs <1.20.1: %v, ожидалось покрытие всей ветки", st)
	}
	if st, _ := MatchBranch("nginx", mustV(t, "1.22"), []string{">=1.23.0 <1.23.2"}); st != BranchNone {
		t.Errorf("1.22 vs >=1.23.0 <1.23.2: %v, ожидалось отсутствие", st)
	}
	if st, _ := MatchBranch("apache_http_server", mustV(t, "2.4"), []string{"=2.4.49"}); st != BranchAmbiguous {
		t.Errorf("2.4 vs =2.4.49: %v", st)
	}
	// точная версия — прежнее поведение
	if st, _ := MatchBranch("nginx", mustV(t, "1.20.0"), []string{">=0.6.18 <1.20.1"}); st != BranchAll {
		t.Errorf("1.20.0 точная: %v", st)
	}

	res := Analyze(context.Background(), repWith(svc(80, "http", "nginx/1.20", "")), Options{Enabled: true})
	if _, ok := cveIDs(res.Findings)["CVE-2021-23017"]; ok {
		t.Error("nginx 1.20: уверенный вывод CVE-2021-23017 при неоднозначной границе <1.20.1")
	}
	lt := limitsText(res)
	if !strings.Contains(lt, "CVE-2021-23017") || !strings.Contains(lt, "однозначно сопоставить") {
		t.Errorf("нет явного ограничения о неоднозначности:\n%s", lt)
	}

	res = Analyze(context.Background(), repWith(svc(80, "http", "nginx/1.18", "")), Options{Enabled: true})
	f, ok := cveIDs(res.Findings)["CVE-2021-23017"]
	if !ok {
		t.Fatal("nginx 1.18: вся ветка 1.18.x входит в <1.20.1 — находка ожидалась")
	}
	if f.Version != "1.18" || strings.Contains(f.Title, "1.18.0") {
		t.Errorf("версия подменена на .0: %q / %q", f.Version, f.Title)
	}
	if !strings.Contains(f.Evidence, "всю ветку") {
		t.Errorf("нет пометки о покрытии всей ветки: %s", f.Evidence)
	}
}

// №3 (P1): все компоненты с недостаточной точностью версии перечислены в Limitations.
func TestStep62_ImpreciseComponentsListed(t *testing.T) {
	rep := repWith(
		svc(80, "http", "nginx/1.20", ""),
		svc(8080, "http", "nginx/1", ""),
		svc(21, "ftp", "vsFTPd 3.0.5", "banner"),
		svc(22, "ssh", "unknown", ""),
	)
	rep.Findings = []model.Finding{{Component: "X-Powered-By", Version: "PHP/7", Module: "http_baseline", Port: 80}}
	res := Analyze(context.Background(), rep, Options{Enabled: true})
	lt := limitsText(res)
	for _, want := range []string{"22/ssh", "nginx 1.20 (порт 80/http)", "nginx «1»", "vsFTPd 3.0.5", "PHP «7»"} {
		if !strings.Contains(lt, want) {
			t.Errorf("в Limitations нет %q:\n%s", want, lt)
		}
	}
}

// №4 (P2): пре-релиз не превращается в стабильную версию для OSV; онлайн-запрос пропускается с объяснением.
func TestStep62_OSVPrereleaseNotStabilized(t *testing.T) {
	for _, s := range []string{"1.2.3-rc1", "4.2rc1", "2.0.3+local"} {
		if v, ok := ParseVersion(s); ok {
			if got, ok := osvVersion(v); ok {
				t.Errorf("%s нормализована для OSV как %q", s, got)
			}
		}
	}
	if got, ok := osvVersion(mustV(t, "2.0.3")); !ok || got != "2.0.3" {
		t.Errorf("стабильная версия: %q %v", got, ok)
	}
	m := newMock(t)
	rep := repWith(svc(80, "http", "WSGIServer/0.2 Django/4.2rc1", ""))
	res := Analyze(context.Background(), rep, m.opts(nil))
	for _, r := range m.all() {
		if strings.Contains(r, "4.2") {
			t.Errorf("пре-релиз ушёл в онлайн-запрос: %s", r)
		}
	}
	if !strings.Contains(limitsText(res), "пре-релиз") {
		t.Errorf("нет ограничения о пропуске пре-релиза:\n%s", limitsText(res))
	}
	oc := &onlineClient{o: m.opts(nil).withDefaults(), cache: openCache("")}
	if _, _, err := oc.lookup(context.Background(), "django", mustV(t, "4.2rc1")); err != errPrerelease {
		t.Errorf("lookup пре-релиза: %v", err)
	}
}

// №5 (P2): строгая валидация вектора CVSS v3.1.
func TestStep62_CVSSStrictVector(t *testing.T) {
	base := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	bad := []string{
		base + "/AV:L", // дубль ключа
		"CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // дубль ключа внутри
		base + "/XX:N", // неизвестная метрика
		"CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  // недопустимое значение
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/", // пустой сегмент
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/E:P",  // нет базовой A
		base + "/E:Q", // недопустимое значение временной метрики
	}
	for _, v := range bad {
		if s, err := BaseScore(v); err == nil {
			t.Errorf("вектор принят (%.1f): %s", s, v)
		}
	}
	s1, err1 := BaseScore(base)
	s2, err2 := BaseScore(base + "/E:P/RL:O/RC:C/CR:H/MAV:L")
	if err1 != nil || err2 != nil || s1 != 9.8 || s2 != 9.8 {
		t.Errorf("корректные векторы: %v %v %v %v", s1, err1, s2, err2)
	}
}

// №6 (P2): неполная пагинация NVD отражена в Limitations; нет заявлений о «самых критичных во всей базе».
func TestStep62_NVDPaginationLimitation(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/rest/json/cves/2.0") {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		hits++
		mu.Unlock()
		var b strings.Builder
		for i := 0; i < 20; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"cve":{"id":"CVE-2031-%05d","descriptions":[{"lang":"en","value":"synthetic"}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}}}`, 10000+i)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"resultsPerPage":20,"startIndex":0,"totalResults":450,"vulnerabilities":[%s]}`, b.String())
	}))
	defer srv.Close()
	cache := filepath.Join(t.TempDir(), "c.json")
	o := Options{Enabled: true, Online: true, NVDBase: srv.URL, OSVBase: srv.URL, NVDInterval: -1, RequestTimeout: 2 * time.Second, CachePath: cache}
	rep := repWith(svc(80, "http", "nginx/1.18.0", ""))
	for round := 0; round < 2; round++ { // второй проход — из кэша: пометки сохраняются
		res := Analyze(context.Background(), rep, o)
		lt := limitsText(res)
		if !strings.Contains(lt, "только первая страница") || !strings.Contains(lt, "20 из 450") {
			t.Errorf("проход %d: нет ограничения о пагинации:\n%s", round, lt)
		}
		if !strings.Contains(lt, "из полученных записей") || strings.Contains(lt, "ограничена") {
			t.Errorf("проход %d: формулировка лимита вводит в заблуждение:\n%s", round, lt)
		}
	}
	if hits != 1 {
		t.Errorf("NVD запрошен %d раз, второй проход должен идти из кэша", hits)
	}
}
