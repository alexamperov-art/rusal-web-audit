package main

import "testing"

// Шаг 7: -web на non-loopback адресе без -web-allow-remote отклоняется (код 2) до открытия сокета.
func TestWebFlagRejectsRemoteBindWithoutPermission(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", "[::]:0", "192.0.2.10:0"} {
		if code := run([]string{"-web", addr, "-out", t.TempDir()}); code != 2 {
			t.Errorf("-web %s: код %d, ожидался 2", addr, code)
		}
	}
	if code := run([]string{"-web", "127.0.0.1:0", "-url", "http://127.0.0.1:1/", "-out", t.TempDir()}); code != 2 {
		t.Errorf("-web вместе с -url: код %d, ожидался 2", code)
	}
	if code := run([]string{"-web", "127.0.0.1:0", "-checks", "nmap_full", "-out", t.TempDir()}); code != 2 {
		t.Errorf("-checks с неизвестным модулем: код %d, ожидался 2", code)
	}
}

func TestChecksFlagUnknownModuleCLI(t *testing.T) {
	if code := run([]string{"-url", "http://127.0.0.1:1/", "-checks", "http_baseline,bogus", "-out", t.TempDir()}); code != 2 {
		t.Errorf("код %d, ожидался 2", code)
	}
}
