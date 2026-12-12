package report

import (
	"os"
	"path/filepath"
	"testing"

	"rusal-web-audit/internal/model"
)

func mkRep(host string) model.TargetReport {
	tg := model.Target{RawURL: "http://" + host + "/", NormalizedURL: "http://" + host + "/", Scheme: "http", Host: host, TargetPort: 80, AllowedPorts: []int{80}}
	return model.TargetReport{Target: tg, Status: "ok", Findings: []model.Finding{}, CheckResults: []model.CheckResult{}, Limitations: []string{}, SummaryCounts: map[model.Severity]int{}}
}

// BUG-10: ошибка записи одного отчёта не останавливает запись остальных и сводки; ошибка фиксируется явно.
func TestWriteBatchContinuesAfterError(t *testing.T) {
	dir := t.TempDir()
	bad, good := mkRep("bad.example.test"), mkRep("good.example.test")
	// на месте <slug>.json лежит непустой каталог: атомарная замена невозможна
	if err := os.MkdirAll(filepath.Join(dir, bad.Target.Slug()+".json", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := model.SummaryReport{TotalTargets: 2, TotalFindingsBySeverity: map[model.Severity]int{}, Targets: []model.TargetSummaryRow{}, TopPriorities: []model.Finding{}}
	errs := WriteBatch(dir, []model.TargetReport{bad, good}, &sum, true, nil)
	if len(errs) != 1 {
		t.Fatalf("ожидалась ровно одна ошибка, получено %v", errs)
	}
	for _, n := range []string{good.Target.Slug() + ".json", good.Target.Slug() + ".md", good.Target.Slug() + ".html", "summary.json", "summary.md", "summary.html"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("не записан %s: %v", n, err)
		}
	}
	found := false
	for _, l := range sum.Limitations {
		if len(l) > 0 && l[:len("не удалось записать отчёт цели")] == "не удалось записать отчёт цели" {
			found = true
		}
	}
	if !found {
		t.Errorf("ошибка записи не отражена в ограничениях сводки: %v", sum.Limitations)
	}
	ents, _ := filepath.Glob(filepath.Join(dir, "*.tmp"))
	if len(ents) != 0 {
		t.Errorf("остались временные файлы: %v", ents)
	}
}
