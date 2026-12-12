package main

import (
	"os"
	"path/filepath"
	"testing"

	"rusal-web-audit/internal/orchestrator"
)

func TestRPSFlagRejectedOutsideRange(t *testing.T) {
	if orchestrator.MaxRPS != 2.0 || orchestrator.DefaultRPS != 2.0 {
		t.Fatalf("ожидали MaxRPS = DefaultRPS = 2.0")
	}
	for _, v := range []string{"0", "-1", "5", "2.5", "100"} {
		out := filepath.Join(t.TempDir(), "out")
		if code := run([]string{"-url", "http://127.0.0.1:9/", "-rps", v, "-out", out}); code != 2 {
			t.Errorf("-rps %s: код %d, ожидали 2", v, code)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("-rps %s: отчёты не должны создаваться при ошибке аргументов", v)
		}
	}
}

func TestRPSFlagAcceptedWithinRange(t *testing.T) {
	// ошибка -ports проверяется после -rps: код 2 здесь означает, что -rps принят, только если
	// сообщение не про -rps; надёжнее проверить допустимые значения через разбор без сети нельзя,
	// поэтому проверяем, что валидация -rps не срабатывает: неверный -ports даёт код 2,
	// а без него запуск на закрытый порт завершается не кодом 2.
	for _, v := range []string{"0.5", "1", "2"} {
		if code := run([]string{"-url", "http://127.0.0.1:9/", "-rps", v, "-timeout", "1s", "-out", t.TempDir()}); code == 2 {
			t.Errorf("-rps %s не должен отклоняться", v)
		}
	}
}
