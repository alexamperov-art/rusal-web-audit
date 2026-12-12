package main

import "testing"

// BUG-03: -web-allow-remote без токена не стартует (код 2); короткий токен — тоже.
func TestWebRemoteRequiresToken(t *testing.T) {
	t.Setenv("AUDIT_WEB_TOKEN", "")
	if code := run([]string{"-web", "0.0.0.0:0", "-web-allow-remote", "-out", t.TempDir()}); code != 2 {
		t.Errorf("remote без токена: код %d, ожидали 2", code)
	}
	if code := run([]string{"-web", "0.0.0.0:0", "-web-allow-remote", "-web-token", "short", "-out", t.TempDir()}); code != 2 {
		t.Errorf("короткий токен: код %d, ожидали 2", code)
	}
	t.Setenv("AUDIT_WEB_TOKEN", "short")
	if code := run([]string{"-web", "0.0.0.0:0", "-web-allow-remote", "-out", t.TempDir()}); code != 2 {
		t.Errorf("короткий токен из окружения: код %d, ожидали 2", code)
	}
}
