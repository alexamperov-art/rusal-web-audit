package scope

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"rusal-web-audit/internal/model"
)

func TestParsePortFilter(t *testing.T) {
	ok := []struct {
		in   string
		mode string
		want []int
	}{
		{"", model.PortModeURLOnly, nil},
		{"   ", model.PortModeURLOnly, nil},
		{"80,443,8080", model.PortModeCustom, []int{80, 443, 8080}},
		{"8000-8003,443", model.PortModeCustom, []int{443, 8000, 8001, 8002, 8003}},
		{"443, 80,443,80-81", model.PortModeCustom, []int{80, 81, 443}},
		{"1-1", model.PortModeCustom, []int{1}},
		{"65535", model.PortModeCustom, []int{65535}},
	}
	for _, c := range ok {
		pf, err := ParsePortFilter(c.in)
		if err != nil {
			t.Fatalf("%q: неожиданная ошибка %v", c.in, err)
		}
		if pf.Mode != c.mode || !reflect.DeepEqual(pf.Ports, c.want) {
			t.Errorf("%q: получили %+v, ожидали mode=%s ports=%v", c.in, pf, c.mode, c.want)
		}
	}
	bad := []string{"0", "65536", "-5", "abc", "80,,443", "90-80", "1-5000", "80-", "1-600,2000-2600", "80;443"}
	for _, in := range bad {
		if _, err := ParsePortFilter(in); err == nil {
			t.Errorf("%q: ожидали ошибку", in)
		}
	}
}

func TestParseTarget(t *testing.T) {
	url0 := model.PortFilter{Mode: model.PortModeURLOnly}
	cases := []struct {
		in, norm, scheme, host string
		port                   int
		allowed                []int
	}{
		{"http://Example.COM", "http://example.com/", "http", "example.com", 80, []int{80}},
		{"https://example.com/app?x=1#frag", "https://example.com/app?x=1", "https", "example.com", 443, []int{443}},
		{"https://example.com:443/", "https://example.com/", "https", "example.com", 443, []int{443}},
		{"  http://10.0.0.5:8080/path  ", "http://10.0.0.5:8080/path", "http", "10.0.0.5", 8080, []int{8080}},
		{"http://[::1]:8000", "http://[::1]:8000/", "http", "::1", 8000, []int{8000}},
	}
	for _, c := range cases {
		tg, err := ParseTarget(c.in, url0)
		if err != nil {
			t.Fatalf("%q: %v", c.in, err)
		}
		if tg.NormalizedURL != c.norm || tg.Scheme != c.scheme || tg.Host != c.host || tg.TargetPort != c.port || !reflect.DeepEqual(tg.AllowedPorts, c.allowed) {
			t.Errorf("%q: получили %+v", c.in, tg)
		}
	}
	for _, in := range []string{"", "example.com", "ftp://example.com", "file:///etc/passwd", "http://", "http://user:pw@example.com", "http://example.com:99999", "http://exa mple.com", "javascript:alert(1)"} {
		if _, err := ParseTarget(in, url0); err == nil {
			t.Errorf("%q: ожидали ошибку", in)
		}
	}
}

func TestParseTargetCustomPorts(t *testing.T) {
	pf, _ := ParsePortFilter("8080,443")
	tg, err := ParseTarget("http://example.com:9000", pf)
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{443, 8080, 9000}; !reflect.DeepEqual(tg.AllowedPorts, want) {
		t.Errorf("AllowedPorts=%v, ожидали %v", tg.AllowedPorts, want)
	}
}

func TestSameHost(t *testing.T) {
	u := func(s string) *url.URL {
		x, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	cases := []struct {
		a, b string
		want bool
	}{
		{"http://example.com/", "http://example.com/login", true},
		{"http://example.com/", "https://example.com/", true}, // апгрейд до HTTPS
		{"http://Example.com/", "http://example.COM./x", true},
		{"https://example.com/", "https://evil.com/", false},
		{"https://example.com/", "https://sub.example.com/", false},
		{"https://example.com/", "https://example.com:8443/", false},
		{"http://example.com:8080/", "http://example.com:8080/x", true},
		{"http://example.com:8080/", "http://example.com:9090/", false},
		{"https://example.com/", "ftp://example.com/", false},
	}
	for _, c := range cases {
		if got := SameHost(u(c.a), u(c.b)); got != c.want {
			t.Errorf("SameHost(%s,%s)=%v, ожидали %v", c.a, c.b, got, c.want)
		}
	}
	if SameHost(nil, u("http://a/")) || SameHost(u("http://a/"), nil) {
		t.Error("nil должен давать false")
	}
	_ = strings.ToLower
}
