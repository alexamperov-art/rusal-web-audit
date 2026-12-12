//go:build unix

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// BUG-14: SIGTERM останавливает CLI и сохраняет частичные отчёты (код 130).
func TestCLISIGTERMKeepsPartialReports(t *testing.T) {
	started := make(chan struct{}, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-time.After(15 * time.Second):
		}
	}))
	defer srv.Close()
	out := filepath.Join(t.TempDir(), "out")
	list := filepath.Join(t.TempDir(), "t.txt")
	_ = os.WriteFile(list, []byte(srv.URL+"\n"), 0o644)
	codeCh := make(chan int, 1)
	go func() {
		codeCh <- run([]string{"-targets", list, "-out", out, "-timeout", "10s", "-checks", "http_baseline", "-cve=false"})
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("мок не получил запрос")
	}
	time.Sleep(100 * time.Millisecond)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-codeCh:
		if code != 130 {
			t.Errorf("код %d, ожидали 130", code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("CLI не остановился по SIGTERM")
	}
	if _, err := os.Stat(filepath.Join(out, "summary.json")); err != nil {
		t.Errorf("частичная сводка не записана: %v", err)
	}
}
