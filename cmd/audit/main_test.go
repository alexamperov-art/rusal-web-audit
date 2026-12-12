package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestRunBatchEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.20.1")
	}))
	defer srv.Close()
	dir := t.TempDir()
	list := filepath.Join(dir, "t.txt")
	_ = os.WriteFile(list, []byte(srv.URL+"\n"), 0o644)
	out := filepath.Join(dir, "out")
	if code := run([]string{"-targets", list, "-out", out, "-rps", "100", "-timeout", "2s", "-ports", "80,8080"}); code != 0 {
		t.Fatalf("код возврата %d", code)
	}
	for _, n := range []string{"summary.json", "summary.md", "summary.html"} {
		if _, err := os.Stat(filepath.Join(out, n)); err != nil {
			t.Errorf("нет %s", n)
		}
	}
}

func TestRunUsageErrors(t *testing.T) {
	if run([]string{}) != 2 {
		t.Error("без аргументов ожидали 2")
	}
	if run([]string{"-url", "http://a.example.com", "-targets", "x.txt"}) != 2 {
		t.Error("оба флага — ожидали 2")
	}
	if run([]string{"-url", "http://a.example.com", "-ports", "99999"}) != 2 {
		t.Error("плохой -ports — ожидали 2")
	}
	if run([]string{"-targets", filepath.Join(t.TempDir(), "none.txt")}) != 3 {
		t.Error("нет файла — ожидали 3")
	}
	if run([]string{"-list-checks"}) != 0 {
		t.Error("-list-checks должен давать 0")
	}
}
