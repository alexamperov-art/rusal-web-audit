package main

import (
	"os"
	"path/filepath"
	"testing"
)

// BUG-01: NaN/Inf в -rps не отключают ограничитель — запуск отклоняется кодом 2 до создания отчётов.
func TestRPSFlagRejectsNaNAndInf(t *testing.T) {
	for _, v := range []string{"nan", "NaN", "inf", "+Inf", "-inf", "1e309"} {
		out := filepath.Join(t.TempDir(), "out")
		if code := run([]string{"-url", "http://127.0.0.1:9/", "-rps", v, "-out", out}); code != 2 {
			t.Errorf("-rps %s: код %d, ожидали 2", v, code)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("-rps %s: отчёты не должны создаваться", v)
		}
	}
}
