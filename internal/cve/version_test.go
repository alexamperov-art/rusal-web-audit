package cve

import "testing"

func mustV(t *testing.T, s string) Version {
	t.Helper()
	v, ok := ParseVersion(s)
	if !ok {
		t.Fatalf("ParseVersion(%q) не разобрана", s)
	}
	return v
}

func TestParseVersionRejectsUnknown(t *testing.T) {
	for _, s := range []string{"", "unknown", "UNKNOWN", "n/a", "N/A", "-", "nginx", "1", "abc1.2", "  "} {
		if _, ok := ParseVersion(s); ok {
			t.Errorf("ParseVersion(%q) не должна считаться версией", s)
		}
	}
}

func TestParseVersionForms(t *testing.T) {
	cases := map[string]string{
		"1.18.0":            "1.18.0",
		"9.2p1":             "9.2p1",
		"8.9p1 Ubuntu-3":    "8.9p1",
		"10.11.6-MariaDB":   "10.11.6",
		"7.4.3-4ubuntu2.19": "7.4.3",
		"v2.4.49":           "2.4.49",
		"9.0.0.M1":          "9.0.0-pre",
		"2.0.0-rc1":         "2.0.0-pre",
		"4.0.30319":         "4.0.30319",
	}
	for in, want := range cases {
		if got := mustV(t, in).String(); got != want {
			t.Errorf("ParseVersion(%q)=%s want %s", in, got, want)
		}
	}
}

func TestCompare(t *testing.T) {
	order := []string{"1.2", "1.2.1", "1.10", "2.0-rc1", "2.0", "2.0p1", "2.0p2", "2.1"}
	for i := range order {
		for j := range order {
			got := Compare(mustV(t, order[i]), mustV(t, order[j]))
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got != want {
				t.Errorf("Compare(%s,%s)=%d want %d", order[i], order[j], got, want)
			}
		}
	}
	if Compare(mustV(t, "1.2"), mustV(t, "1.2.0")) != 0 {
		t.Error("1.2 должно равняться 1.2.0")
	}
	if Compare(mustV(t, "1.9"), mustV(t, "1.10")) >= 0 {
		t.Error("числовое, а не лексикографическое сравнение")
	}
}

func TestRangeBoundaries(t *testing.T) {
	type tc struct {
		rng, ver string
		want     bool
	}
	for _, c := range []tc{
		{">=1.9.5 <1.16.1", "1.9.5", true},
		{">=1.9.5 <1.16.1", "1.9.4", false},
		{">=1.9.5 <1.16.1", "1.16.0", true},
		{">=1.9.5 <1.16.1", "1.16.1", false}, // < исключает границу
		{">1.0.0", "1.0.0", false},
		{">1.0.0", "1.0.1", true},
		{"<=2.4.38", "2.4.38", true}, // <= включает границу
		{"<=2.4.38", "2.4.39", false},
		{"=2.4.49", "2.4.49", true},
		{"=2.4.49", "2.4.50", false},
		{"<9.3p2", "9.3p1", true},
		{"<9.3p2", "9.3p2", false},
		{"<9.3p2", "9.2p1", true},
		{">=8.5 <9.8", "9.2p1", true},
		{">=8.5 <9.8", "9.8p1", false}, // 9.8p1 >= 9.8
		{">=8.5 <9.8", "8.4p1", false},
		{"<9.9p2", "9.9p1", true},
		{"<9.9p2", "9.9", true},
	} {
		cs, err := ParseRange(c.rng)
		if err != nil {
			t.Fatal(err)
		}
		if got := InRange(mustV(t, c.ver), cs); got != c.want {
			t.Errorf("%q in %q = %v want %v", c.ver, c.rng, got, c.want)
		}
	}
}

func TestMatchAnyIsOrAcrossRanges(t *testing.T) {
	rs := []string{">=1.1.3 <1.22.1", ">=1.23.0 <1.23.2"}
	if _, ok := MatchAny(mustV(t, "1.22.5"), rs); ok {
		t.Error("1.22.5 между диапазонами — не затронута")
	}
	if r, ok := MatchAny(mustV(t, "1.23.1"), rs); !ok || r != rs[1] {
		t.Errorf("ожидали второй диапазон, получили %q %v", r, ok)
	}
}

func TestParseRangeErrors(t *testing.T) {
	for _, s := range []string{"", "1.2.3", ">=abc", ">="} {
		if _, err := ParseRange(s); err == nil {
			t.Errorf("ParseRange(%q) должна вернуть ошибку", s)
		}
	}
}
