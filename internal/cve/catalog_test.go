package cve

import (
	"regexp"
	"strings"
	"testing"

	"rusal-web-audit/internal/model"
)

// Каждый балл каталога обязан совпадать с пересчётом по вектору CVSS v3.1 — защита от опечаток и выдуманных оценок.
func TestCatalogScoresMatchVectors(t *testing.T) {
	for _, e := range catalog {
		got, err := BaseScore(e.Vector)
		if err != nil {
			t.Errorf("%s: %v", e.CVE, err)
			continue
		}
		if got != e.CVSS {
			t.Errorf("%s: балл %.1f не совпадает с расчётом по вектору %s = %.1f", e.CVE, e.CVSS, e.Vector, got)
		}
	}
}

func TestCatalogIntegrity(t *testing.T) {
	idRe := regexp.MustCompile("^CVE-\\d{4}-\\d{4,}$")
	seen := map[string]bool{}
	for _, e := range catalog {
		if !idRe.MatchString(e.CVE) {
			t.Errorf("неверный CVE ID %q", e.CVE)
		}
		k := e.CVE + "|" + e.Product
		if seen[k] {
			t.Errorf("дубль в каталоге: %s", k)
		}
		seen[k] = true
		if _, ok := displayNames[e.Product]; !ok {
			t.Errorf("%s: нет displayName для %q", e.CVE, e.Product)
		}
		if len(e.Affected) == 0 || e.Fixed == "" || e.Summary == "" || e.CVSS <= 0 || !strings.HasPrefix(e.Vector, "CVSS:3.1/") {
			t.Errorf("%s: неполная запись", e.CVE)
		}
		for _, r := range e.Affected {
			if _, err := ParseRange(r); err != nil {
				t.Errorf("%s: диапазон %q: %v", e.CVE, r, err)
			}
		}
		if e.Source != SourceOffline {
			t.Errorf("%s: Source=%q", e.CVE, e.Source)
		}
	}
	if len(catalog) < 50 {
		t.Errorf("каталог неожиданно мал: %d", len(catalog))
	}
}

func TestBaseScoreKnownVectors(t *testing.T) {
	for v, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9,
		"CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N": 5.3,
	} {
		got, err := BaseScore(v)
		if err != nil || got != want {
			t.Errorf("%s = %v (%v), want %v", v, got, err, want)
		}
	}
	for _, bad := range []string{"", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "garbage"} {
		if _, err := BaseScore(bad); err == nil {
			t.Errorf("%q должен быть отвергнут", bad)
		}
	}
}

func TestSeverityFromCVSS(t *testing.T) {
	for s, want := range map[float64]model.Severity{
		10: model.SeverityCritical, 9.0: model.SeverityCritical, 8.9: model.SeverityHigh, 7.0: model.SeverityHigh,
		6.9: model.SeverityMedium, 4.0: model.SeverityMedium, 3.9: model.SeverityLow, 0.1: model.SeverityLow, 0: model.SeverityInfo,
	} {
		if got := SeverityFromCVSS(s); got != want {
			t.Errorf("CVSS %.1f -> %s want %s", s, got, want)
		}
	}
}
