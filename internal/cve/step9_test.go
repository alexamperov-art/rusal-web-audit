package cve

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"rusal-web-audit/internal/model"
)

// Шаг 9: дедупликация CVE по портам, осмысленные заголовки, компоненты из пассивных источников.

func TestStep9_DedupSameVersionAcrossPorts(t *testing.T) {
	one := Analyze(context.Background(), repWith(svc(80, "http", "nginx/1.18.0", "HTTP-заголовок Server: nginx/1.18.0")), Options{Enabled: true})
	two := Analyze(context.Background(), repWith(
		svc(80, "http", "nginx/1.18.0", "HTTP-заголовок Server: nginx/1.18.0"),
		svc(443, "https", "nginx/1.18.0", "HTTPS HEAD Server header: nginx/1.18.0"),
	), Options{Enabled: true})
	if len(one.Findings) == 0 {
		t.Fatal("для nginx 1.18.0 ожидались находки")
	}
	// раньше: 2×N находок (по одной на порт); теперь N — по одной на (product, version, CVE)
	if len(two.Findings) != len(one.Findings) {
		t.Fatalf("два порта с одинаковой версией: %d находок, ожидалось %d (без дублей по портам)", len(two.Findings), len(one.Findings))
	}
	oneIDs := map[string]string{}
	for _, f := range one.Findings {
		oneIDs[f.CVE[0]] = f.ID
	}
	for _, f := range two.Findings {
		if f.Component != "nginx 1.18.0 (порты 80, 443)" || f.Port != 80 || f.Version != "1.18.0" {
			t.Errorf("%s: component=%q port=%d", f.CVE[0], f.Component, f.Port)
		}
		for _, must := range []string{"служба 80/", "служба 443/", "HTTP-заголовок Server: nginx/1.18.0", "HTTPS HEAD Server header: nginx/1.18.0", "порты 80, 443"} {
			if !strings.Contains(f.Evidence, must) {
				t.Errorf("%s: в Evidence нет %q", f.CVE[0], must)
			}
		}
		if oneIDs[f.CVE[0]] != f.ID {
			t.Errorf("%s: ID зависит от набора портов (%s vs %s) — Diff станет нестабильным", f.CVE[0], oneIDs[f.CVE[0]], f.ID)
		}
	}
	// основной порт цели предпочтительнее минимального
	rep := repWith(svc(80, "http", "nginx/1.18.0", ""), svc(443, "https", "nginx/1.18.0", ""))
	rep.Target.TargetPort = 443
	for _, f := range Analyze(context.Background(), rep, Options{Enabled: true}).Findings {
		if f.Port != 443 {
			t.Errorf("%s: Port=%d, ожидался основной порт цели 443", f.CVE[0], f.Port)
		}
	}
}

func TestStep9_DifferentProductsOrVersionsStaySeparate(t *testing.T) {
	rep := repWith(
		svc(443, "https", "nginx/1.18.0", ""),
		svc(8080, "http", "nginx/1.20.0", ""),
		svc(22, "ssh", "OpenSSH_8.2p1", "SSH-2.0-OpenSSH_8.2p1"),
	)
	res := Analyze(context.Background(), rep, Options{Enabled: true})
	var resolver []model.Finding
	ssh := 0
	for _, f := range res.Findings {
		if f.CVE[0] == "CVE-2021-23017" {
			resolver = append(resolver, f)
		}
		if strings.HasPrefix(f.Component, "OpenSSH 8.2p1 (порт 22)") {
			ssh++
		}
	}
	if len(resolver) != 2 {
		t.Fatalf("nginx 1.18.0 и 1.20.0 — разные версии, ожидались 2 находки CVE-2021-23017, получено %d", len(resolver))
	}
	comps := resolver[0].Component + " | " + resolver[1].Component
	if !strings.Contains(comps, "nginx 1.18.0 (порт 443)") || !strings.Contains(comps, "nginx 1.20.0 (порт 8080)") || resolver[0].ID == resolver[1].ID {
		t.Errorf("находки разных версий: %s (ID %s / %s)", comps, resolver[0].ID, resolver[1].ID)
	}
	if ssh == 0 {
		t.Error("для OpenSSH 8.2p1 на 22 ожидались отдельные находки")
	}
}

func TestStep9_MeaningfulTitles(t *testing.T) {
	res := Analyze(context.Background(), repWith(svc(80, "http", "nginx/1.18.0", "")), Options{Enabled: true})
	got := cveIDs(res.Findings)
	if f := got["CVE-2021-23017"]; f.Title != "CVE-2021-23017: ошибка резолвера: повреждение памяти через DNS-ответ (nginx 1.18.0)" {
		t.Errorf("заголовок: %q", f.Title)
	}
	seen := map[string]bool{}
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "входит в затронутый диапазон") {
			t.Errorf("шаблонный заголовок: %s", f.Title)
		}
		if seen[f.Title] {
			t.Errorf("одинаковые заголовки: %s", f.Title)
		}
		seen[f.Title] = true
	}
	// онлайн-запись: первое предложение, обрезка по границе слова
	e := Entry{CVE: "CVE-2030-0001", Summary: "Jenkins 2.441 and earlier, LTS 2.426.2 and earlier does not disable a feature of its CLI command parser that replaces an '@' character. Second sentence."}
	title := findingTitle(e, "Jenkins", "2.441")
	if !strings.HasPrefix(title, "CVE-2030-0001: Jenkins 2.441 and earlier") || !strings.HasSuffix(title, "… (Jenkins 2.441)") || strings.Contains(title, "Second") {
		t.Errorf("онлайн-заголовок: %q", title)
	}
	if st := shortTitle(e.Summary, maxTitleRunes); utf8.RuneCountInString(st) > maxTitleRunes+1 || strings.HasSuffix(strings.TrimSuffix(st, "…"), " ") {
		t.Errorf("обрезка: %q", st)
	}
	if got := shortTitle("HTTP/2 Rapid Reset DoS.", maxTitleRunes); got != "HTTP/2 Rapid Reset DoS" {
		t.Errorf("короткое описание: %q", got)
	}
	// пустое описание — прежний формат
	if got := findingTitle(Entry{CVE: "CVE-2030-0002"}, "nginx", "1.18.0"); got != "CVE-2030-0002: nginx 1.18.0 входит в затронутый диапазон версий" {
		t.Errorf("фолбэк: %q", got)
	}
}

func TestStep9_CatalogTitles(t *testing.T) {
	inCatalog := map[string]bool{}
	for _, e := range catalog {
		inCatalog[e.CVE] = true
		if e.Title == "" {
			t.Errorf("%s: нет краткого названия", e.CVE)
		}
		if n := utf8.RuneCountInString(e.Title); n > maxTitleRunes {
			t.Errorf("%s: название длиннее %d символов (%d)", e.CVE, maxTitleRunes, n)
		}
	}
	for id := range catalogTitles {
		if !inCatalog[id] {
			t.Errorf("название для %s есть, а записи в каталоге нет", id)
		}
	}
	if CatalogSize() != 82 {
		t.Errorf("размер каталога %d, ожидалось 82", CatalogSize())
	}
}

func compRep(cs ...model.ComponentInfo) model.TargetReport {
	rep := repWith()
	rep.Components = cs
	return rep
}

func TestStep9_PassiveComponentsMatched(t *testing.T) {
	c := func(product, ver, basis string) model.ComponentInfo {
		return model.ComponentInfo{Port: 80, Product: product, Version: ver, Kind: model.ComponentFromHTMLAsset, Basis: basis}
	}
	cases := []struct {
		comp    model.ComponentInfo
		want    []string
		mustNot []string
	}{
		{c("jQuery", "3.4.1", "HTML <script src>: /js/jquery-3.4.1.min.js"), []string{"CVE-2020-11022", "CVE-2020-11023"}, []string{"CVE-2019-11358"}},
		{c("jQuery", "3.5.0", ""), nil, []string{"CVE-2020-11022", "CVE-2020-11023", "CVE-2019-11358"}},
		{c("Bootstrap", "3.3.7", ""), []string{"CVE-2019-8331"}, nil},
		{c("Bootstrap", "4.2.1", ""), nil, []string{"CVE-2019-8331"}},
		{c("Lodash", "4.17.20", ""), []string{"CVE-2021-23337"}, []string{"CVE-2020-8203", "CVE-2019-10744", "CVE-2018-16487"}},
		{c("Jenkins", "2.441", "HTTP header X-Jenkins: 2.441"), []string{"CVE-2024-23897"}, nil},
		{c("Jenkins", "2.426.2", ""), []string{"CVE-2024-23897"}, nil},
		{c("Jenkins", "2.426.3", ""), nil, []string{"CVE-2024-23897"}},
		{c("Jenkins", "2.440.1", ""), nil, []string{"CVE-2024-23897"}},
		{c("Jenkins", "2.442", ""), nil, []string{"CVE-2024-23897"}},
		{c("WordPress", "6.2", ""), []string{"CVE-2023-2745"}, []string{"CVE-2022-21661"}},
		{c("WordPress", "5.8.2", ""), []string{"CVE-2022-21661", "CVE-2023-2745"}, nil},
		{c("WordPress", "5.8.3", ""), []string{"CVE-2023-2745"}, []string{"CVE-2022-21661"}},
		{c("WordPress", "6.4.2", ""), nil, []string{"CVE-2022-21661", "CVE-2023-2745"}},
	}
	for _, tc := range cases {
		res := Analyze(context.Background(), compRep(tc.comp), Options{Enabled: true})
		got := cveIDs(res.Findings)
		for _, id := range tc.want {
			f, ok := got[id]
			if !ok {
				t.Errorf("%s %s: нет %s", tc.comp.Product, tc.comp.Version, id)
				continue
			}
			if tc.comp.Basis != "" && !strings.Contains(f.Evidence, tc.comp.Basis) {
				t.Errorf("%s: в Evidence нет основания %q", id, tc.comp.Basis)
			}
		}
		for _, id := range tc.mustNot {
			if _, bad := got[id]; bad {
				t.Errorf("%s %s: ложное срабатывание %s", tc.comp.Product, tc.comp.Version, id)
			}
		}
	}
	// продукт вне покрытия — без находок, но с честным ограничением
	res := Analyze(context.Background(), compRep(c("Hugo", "0.120.4", "HTML <meta name=\"generator\">: Hugo 0.120.4")), Options{Enabled: true})
	if len(res.Findings) != 0 || !strings.Contains(limitsText(res), "Hugo 0.120.4") {
		t.Errorf("Hugo: %d находок, ограничения: %s", len(res.Findings), limitsText(res))
	}
	// одинаковый компонент из заголовка и страницы ошибки на одном порту — без дублей
	rep := repWith(svc(80, "http", "nginx/1.18.0", "HTTP-заголовок Server: nginx/1.18.0"))
	rep.Components = []model.ComponentInfo{{Port: 80, Product: "nginx", Version: "1.18.0", Kind: model.ComponentFromErrorPage, Basis: "HTTP error body footer (HTTP 404): nginx/1.18.0"}}
	n := map[string]int{}
	for _, f := range Analyze(context.Background(), rep, Options{Enabled: true}).Findings {
		n[f.CVE[0]]++
	}
	if n["CVE-2021-23017"] != 1 {
		t.Errorf("CVE-2021-23017: %d находок, ожидалась 1", n["CVE-2021-23017"])
	}
}
