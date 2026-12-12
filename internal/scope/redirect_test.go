package scope

import (
	"net/url"
	"testing"

	"rusal-web-audit/internal/model"
)

func TestAllowRedirect(t *testing.T) {
	mk := func(raw, ports string) model.Target {
		pf, err := ParsePortFilter(ports)
		if err != nil {
			t.Fatal(err)
		}
		tg, err := ParseTarget(raw, pf)
		if err != nil {
			t.Fatal(err)
		}
		return tg
	}
	u := func(s string) *url.URL {
		x, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	cases := []struct {
		name   string
		target model.Target
		next   string
		want   bool
	}{
		{"тот же хост и порт", mk("http://example.com/", ""), "http://example.com/login", true},
		{"регистр хоста", mk("http://Example.com/", ""), "http://EXAMPLE.com/x", true},
		{"http->https запрещён, если 443 не в AllowedPorts", mk("http://example.com/", ""), "https://example.com/", false},
		{"http->https разрешён, если 443 в AllowedPorts", mk("http://example.com/", "443"), "https://example.com/", true},
		{"https->http запрещён без 80", mk("https://example.com/", ""), "http://example.com/", false},
		{"другой порт вне AllowedPorts", mk("http://example.com:8080/", ""), "http://example.com:9090/", false},
		{"другой порт из AllowedPorts", mk("http://example.com:8080/", "9090"), "http://example.com:9090/", true},
		{"другой хост", mk("http://example.com/", ""), "http://evil.com/", false},
		{"поддомен", mk("http://example.com/", ""), "http://sub.example.com/", false},
		{"схема ftp", mk("http://example.com/", "21"), "ftp://example.com:21/", false},
		{"путь: внутри префикса", mk("http://example.com/team-03/app1", ""), "http://example.com/team-03/app1/login", true},
		{"путь: сам префикс", mk("http://example.com/team-03/app1", ""), "http://example.com/team-03/app1", true},
		{"путь: другой подпуть /team-04/", mk("http://example.com/team-03/app1", ""), "http://example.com/team-04/app2", false},
		{"путь: корень вместо префикса", mk("http://example.com/team-03/app1", ""), "http://example.com/", false},
		{"путь: похожий префикс app10", mk("http://example.com/team-03/app1", ""), "http://example.com/team-03/app10", false},
		{"путь: обход через ..", mk("http://example.com/team-03/app1", ""), "http://example.com/team-03/app1/../../team-04/x", false},
		{"путь цели '/' — любой путь на хосте", mk("http://example.com/", ""), "http://example.com/anything/else", true},
	}
	for _, c := range cases {
		if got := AllowRedirect(c.target, u(c.next)); got != c.want {
			t.Errorf("%s: AllowRedirect(%s -> %s)=%v, ожидали %v", c.name, c.target.NormalizedURL, c.next, got, c.want)
		}
	}
	if AllowRedirect(model.Target{}, nil) {
		t.Error("nil next должен давать false")
	}
}

func TestAllowRedirectEncodedSeparators(t *testing.T) {
	mk := func(raw string) model.Target {
		tg, err := ParseTarget(raw, model.PortFilter{Mode: model.PortModeURLOnly})
		if err != nil {
			t.Fatal(err)
		}
		return tg
	}
	pref := mk("http://example.com/team-03/app1")
	root := mk("http://example.com/")
	app := mk("http://example.com/team-03/app")
	enc := mk("http://example.com/team%2f03/app")
	cases := []struct {
		name   string
		target model.Target
		next   string
		want   bool
	}{
		{"%2f в хвосте", pref, "http://example.com/team-03/app1%2fx", false},
		{"%2F в хвосте", pref, "http://example.com/team-03/app1/%2Fx", false},
		{"%2f вместо слэша к другому подпути", pref, "http://example.com/team-03%2fapp1", false},
		{"%5c", pref, "http://example.com/team-03/app1/%5cx", false},
		{"%5C", pref, "http://example.com/team-03/app1/%5Cx", false},
		{"%2e%2e", pref, "http://example.com/team-03/app1/%2e%2e/%2e%2e/team-04/x", false},
		{"%2E%2E", pref, "http://example.com/team-03/app1/%2E%2E/%2E%2E/team-04/x", false},
		{"%2e%2e при корневой цели", root, "http://example.com/a/%2e%2e/b", false},
		{"%2f при корневой цели", root, "http://example.com/a%2fb", false},
		{"//evil.com как путь при префиксе", pref, "http://example.com//evil.com/x", false},
		{"//evil.com как путь при корневой цели (тот же хост)", root, "http://example.com//evil.com/x", true},
		{"схема-относительный //evil.com", root, "//evil.com/x", false},
		{"app-other вне префикса app", app, "http://example.com/team-03/app-other", false},
		{"app/x внутри префикса app", app, "http://example.com/team-03/app/x", true},
		{"trailing slash у next", pref, "http://example.com/team-03/app1/", true},
		{"trailing slash у цели", mk("http://example.com/team-03/app1/"), "http://example.com/team-03/app1", true},
		{"обычный путь внутри", pref, "http://example.com/team-03/app1/login?x=1%202", true},
		{"цель с %2f: тот же префикс (регистр %2F)", enc, "http://example.com/team%2F03/app/x", true},
		{"цель с %2f: подмена на реальный слэш", enc, "http://example.com/team/03/app", false},
		{"цель с %2f: %2e%2e после префикса", enc, "http://example.com/team%2f03/app/%2e%2e", false},
		{"цель с %2f: другой префикс", enc, "http://example.com/team%2f04/app", false},
	}
	for _, c := range cases {
		u, err := url.Parse(c.next)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := AllowRedirect(c.target, u); got != c.want {
			t.Errorf("%s: AllowRedirect(%s -> %s)=%v, ожидали %v", c.name, c.target.NormalizedURL, c.next, got, c.want)
		}
	}
}
