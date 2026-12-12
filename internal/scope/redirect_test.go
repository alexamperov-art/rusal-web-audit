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
