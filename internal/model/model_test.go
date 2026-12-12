package model

import "testing"

func TestSeverityWeightOrder(t *testing.T) {
	prev := 100
	for _, s := range AllSeverities {
		if !s.Valid() || s.Weight() >= prev {
			t.Fatalf("порядок весов нарушен на %s", s)
		}
		prev = s.Weight()
	}
	if Severity("x").Valid() {
		t.Error("неизвестная критичность не должна быть валидной")
	}
}

func TestSlugUnique(t *testing.T) {
	a := Target{Scheme: "http", Host: "a.example.com", TargetPort: 80, NormalizedURL: "http://a.example.com/"}
	b := Target{Scheme: "http", Host: "a.example.com", TargetPort: 80, NormalizedURL: "http://a.example.com/app"}
	c := Target{Scheme: "http", Host: "::1", TargetPort: 8000, NormalizedURL: "http://[::1]:8000/"}
	if a.Slug() != "http_a.example.com_80" || a.Slug() == b.Slug() {
		t.Errorf("slug: %s %s", a.Slug(), b.Slug())
	}
	if c.Slug() != "http_target_8000" && c.Slug() != "http_1_8000" {
		t.Logf("slug IPv6: %s", c.Slug())
	}
}
