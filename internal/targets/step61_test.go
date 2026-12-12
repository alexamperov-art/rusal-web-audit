package targets

import (
	"fmt"
	"testing"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/scope"
)

func portsOf(t model.Target) string { return fmt.Sprint(t.AllowedPorts) }

func custom(t *testing.T, spec string) model.PortFilter {
	t.Helper()
	pf, err := scope.ParsePortFilter(spec)
	if err != nil {
		t.Fatal(err)
	}
	return pf
}

func TestCSVPerTargetPortsURLOnly(t *testing.T) {
	p := writeTmp(t, "t.csv", "url,ports,https_port\n"+
		"http://a.example.test/,\"8443, 9000\",8443\n"+
		"http://b.example.test/,7000;7001,\n"+
		"http://c.example.test/,,\n"+
		"https://d.example.test:9443/,,\n")
	got, errs, err := LoadFromFile(p, urlOnly)
	if err != nil || len(errs) != 0 {
		t.Fatalf("err=%v errs=%v", err, errs)
	}
	if len(got) != 4 {
		t.Fatalf("целей %d", len(got))
	}
	want := map[string]string{
		"a.example.test": "[80 8443 9000]",
		"b.example.test": "[80 7000 7001]",
		"c.example.test": "[80]",
		"d.example.test": "[9443]",
	}
	for _, tg := range got {
		if portsOf(tg) != want[tg.Host] {
			t.Errorf("%s: AllowedPorts=%s, ожидалось %s", tg.Host, portsOf(tg), want[tg.Host])
		}
	}
	if got[0].HTTPSPort != 8443 {
		t.Errorf("HTTPSPort=%d", got[0].HTTPSPort)
	}
	for _, tg := range got[1:] {
		if tg.HTTPSPort != 0 {
			t.Errorf("%s: HTTPSPort=%d, ожидался 0", tg.Host, tg.HTTPSPort)
		}
	}
}

func TestCSVPortsCaseInsensitiveHeadersAndColumns(t *testing.T) {
	p := writeTmp(t, "t.csv", "URL,PORTS,HTTP_Port,HTTPS_PORT,Extra_Port\n"+
		"http://a.example.test/,8080,,8443,9000 9001\n")
	got, errs, err := LoadFromFile(p, urlOnly)
	if err != nil || len(errs) != 0 || len(got) != 1 {
		t.Fatalf("err=%v errs=%v n=%d", err, errs, len(got))
	}
	if portsOf(got[0]) != "[80 8080 8443 9000 9001]" || got[0].HTTPSPort != 8443 {
		t.Errorf("AllowedPorts=%s https=%d", portsOf(got[0]), got[0].HTTPSPort)
	}
}

func TestCSVPortsExplicitGlobalPortsIntersection(t *testing.T) {
	p := writeTmp(t, "t.csv", "url,ports,https_port\n"+
		"http://a.example.test/,\"8443,9000\",8443\n"+ // 9000 не входит в -ports
		"http://b.example.test/,9000,9000\n"+ // ни один персональный порт не входит в -ports
		"http://c.example.test/,,\n") // без персональных портов — действует -ports
	pf := custom(t, "443,8443")
	got, errs, err := LoadFromFile(p, pf)
	if err != nil || len(errs) != 0 || len(got) != 3 {
		t.Fatalf("err=%v errs=%v n=%d", err, errs, len(got))
	}
	want := map[string]string{
		"a.example.test": "[80 8443]",
		"b.example.test": "[80]",
		"c.example.test": "[80 443 8443]",
	}
	for _, tg := range got {
		if portsOf(tg) != want[tg.Host] {
			t.Errorf("%s: AllowedPorts=%s, ожидалось %s", tg.Host, portsOf(tg), want[tg.Host])
		}
		for _, p := range tg.AllowedPorts {
			if p != tg.TargetPort && p != 443 && p != 8443 {
				t.Errorf("%s: порт %d вне глобального -ports", tg.Host, p)
			}
		}
	}
	if got[0].HTTPSPort != 8443 {
		t.Errorf("a: HTTPSPort=%d", got[0].HTTPSPort)
	}
	if got[1].HTTPSPort != 0 {
		t.Errorf("b: https_port 9000 вне -ports, HTTPSPort должен быть 0, получено %d", got[1].HTTPSPort)
	}
}

func TestCSVInvalidPortsReportedAndRowSkipped(t *testing.T) {
	p := writeTmp(t, "t.csv", "url,ports\n"+
		"http://a.example.test/,0\n"+
		"http://b.example.test/,70000\n"+
		"http://c.example.test/,abc\n"+
		"http://d.example.test/,8080\n")
	got, errs, err := LoadFromFile(p, urlOnly)
	if err != nil {
		t.Fatal(err)
	}
	if len(errs) != 3 || len(got) != 1 || got[0].Host != "d.example.test" {
		t.Errorf("errs=%v got=%+v", errs, got)
	}
}

func TestCSVBackwardCompatibleAndTXTUnaffected(t *testing.T) {
	// CSV без заголовка: вторая колонка не трактуется как порты
	p := writeTmp(t, "t.csv", "http://a.example.test/,8080\nhttps://b.example.test,9000\n")
	got, errs, err := LoadFromFile(p, urlOnly)
	if err != nil || len(errs) != 0 || len(got) != 2 {
		t.Fatalf("err=%v errs=%v n=%d", err, errs, len(got))
	}
	if portsOf(got[0]) != "[80]" || portsOf(got[1]) != "[443]" {
		t.Errorf("без заголовка порты не должны применяться: %s %s", portsOf(got[0]), portsOf(got[1]))
	}
	// заголовок без колонок портов
	p = writeTmp(t, "u.csv", "name,url\nA,http://a.example.test\n")
	got, _, _ = LoadFromFile(p, custom(t, "8080"))
	if len(got) != 1 || portsOf(got[0]) != "[80 8080]" {
		t.Errorf("обычный CSV с -ports: %+v", got)
	}
	// TXT
	p = writeTmp(t, "t.txt", "http://a.example.test/\n")
	got, _, _ = LoadFromFile(p, urlOnly)
	if len(got) != 1 || portsOf(got[0]) != "[80]" || got[0].HTTPSPort != 0 {
		t.Errorf("TXT: %+v", got)
	}
}

func TestCSVScopeDoesNotLeakBetweenTargets(t *testing.T) {
	p := writeTmp(t, "t.csv", "url,ports\n"+
		"http://a.example.test/,8443\n"+
		"http://b.example.test/,\n"+
		"http://a.example.test:8080/,9999\n")
	got, _, err := LoadFromFile(p, urlOnly)
	if err != nil || len(got) != 3 {
		t.Fatalf("err=%v n=%d", err, len(got))
	}
	if portsOf(got[0]) != "[80 8443]" || portsOf(got[1]) != "[80]" || portsOf(got[2]) != "[8080 9999]" {
		t.Errorf("scope протёк между целями: %s | %s | %s", portsOf(got[0]), portsOf(got[1]), portsOf(got[2]))
	}
}
