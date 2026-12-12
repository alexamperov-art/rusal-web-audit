package web

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
)

// BUG-05: итоговый статус запуска.
func TestOutcomeStatus(t *testing.T) {
	r := func(st ...string) []model.TargetReport {
		var out []model.TargetReport
		for _, s := range st {
			out = append(out, model.TargetReport{Status: s})
		}
		return out
	}
	cases := []struct {
		in   []model.TargetReport
		want string
	}{
		{r("ok", "ok"), StatusDone},
		{r("ok", "partial"), StatusPartial},
		{r("ok", "failed"), StatusPartial},
		{r("partial"), StatusPartial},
		{r("failed", "failed"), StatusFailed},
		{r("failed"), StatusFailed},
		{nil, StatusFailed},
	}
	for i, c := range cases {
		if got := outcomeStatus(c.in); got != c.want {
			t.Errorf("случай %d: %s, ожидали %s", i, got, c.want)
		}
	}
}

func TestRunStatusPartialAndFailedEndToEnd(t *testing.T) {
	mock := fastTarget(t)
	e := newEnv(t, "", ServerOptions{})
	run := func(urls string) runResp {
		resp, b := e.postJSON(map[string]any{"urls": urls, "checks": []string{"http_baseline"}, "rps": 2})
		if resp.StatusCode != 201 && resp.StatusCode != 200 && resp.StatusCode != 202 {
			t.Fatalf("создание: %d %s", resp.StatusCode, b)
		}
		return e.waitFinal(decodeRun(t, b).ID, 40*time.Second)
	}
	if got := run(mock.URL + "/\nhttp://127.0.0.1:1/"); got.Status != StatusPartial {
		t.Errorf("ok + недоступная цель: статус %q, ожидали partial (ошибка: %q)", got.Status, got.Error)
	}
	if got := run("http://127.0.0.1:1/"); got.Status != StatusFailed {
		t.Errorf("все цели недоступны: статус %q, ожидали failed", got.Status)
	}
	if got := run(mock.URL + "/"); got.Status != StatusDone {
		t.Errorf("все цели ok: статус %q, ожидали done (ошибка: %q)", got.Status, got.Error)
	}
}

// BUG-14: остановка сервера по сигналу сохраняет частичные отчёты, запуск получает статус interrupted.
func TestShutdownKeepsPartialReports(t *testing.T) {
	slow := slowTarget(t)
	e := newEnv(t, "", ServerOptions{})
	resp, b := e.postJSON(map[string]any{"urls": slow.URL + "/", "checks": []string{"http_baseline"}, "rps": 2})
	if resp.StatusCode >= 300 {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	id := decodeRun(t, b).ID
	e.waitRunning(id)
	e.m.Shutdown(ctxTimeout(15 * time.Second))
	run, ok := e.m.Get(id)
	if !ok || run.Status != StatusInterrupted {
		t.Fatalf("статус после Shutdown: %+v", run)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "runs", id, "summary.json")); err != nil {
		t.Errorf("сводка частичных результатов не записана: %v", err)
	}
}

// BUG-11: ошибка переименования run.json возвращается, временный файл не остаётся.
func TestSaveReportsRenameError(t *testing.T) {
	m, err := NewRunManager(ManagerOptions{OutDir: t.TempDir(), RequestTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(m.base, "r1")
	if err := os.MkdirAll(filepath.Join(dir, runFile, "blocker"), 0o755); err != nil { // run.json — непустой каталог: rename невозможен
		t.Fatal(err)
	}
	r := &Run{ID: "r1", Status: StatusDone}
	if err := m.save(r); err == nil {
		t.Error("ожидалась ошибка переименования")
	}
	if _, err := os.Stat(filepath.Join(dir, runFile+".tmp")); !os.IsNotExist(err) {
		t.Errorf("временный файл должен быть удалён: %v", err)
	}
	// нормальный путь
	dir2 := filepath.Join(m.base, "r2")
	_ = os.MkdirAll(dir2, 0o755)
	if err := m.save(&Run{ID: "r2", Status: StatusDone}); err != nil {
		t.Errorf("штатное сохранение: %v", err)
	}
}
