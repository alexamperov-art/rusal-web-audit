package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
)

func TestWriteTargetAndSummary(t *testing.T) {
	cv := 7.5
	f := model.Finding{ID: "X-1", TargetURL: "http://a.example.com/", Component: "nginx", Version: "1.0", Title: "T <script>|x", Status: model.StatusPotential,
		Severity: model.SeverityHigh, CVE: []string{"CVE-2000-0001"}, CVSSv31: &cv, CVSSSource: "NVD", Evidence: "ev", Recommendation: "rec", Module: "m", ObservedAt: time.Now()}
	tg := model.Target{NormalizedURL: "http://a.example.com/", Scheme: "http", Host: "a.example.com", TargetPort: 80, AllowedPorts: []int{80}}
	tr := model.TargetReport{Target: tg, Status: model.TargetOK, Findings: []model.Finding{f}, SummaryCounts: map[model.Severity]int{model.SeverityHigh: 1}}
	dir := t.TempDir()
	if _, err := WriteTarget(dir, tr); err != nil {
		t.Fatal(err)
	}
	h, _ := os.ReadFile(filepath.Join(dir, tg.Slug()+".html"))
	if strings.Contains(string(h), "<script>|x") || !strings.Contains(string(h), "7.5 (NVD)") {
		t.Error("HTML не экранирован или нет CVSS")
	}
	sum := model.SummaryReport{GeneratedAt: time.Now(), SourceFile: "t.txt", PortFilter: model.PortFilter{Mode: model.PortModeURLOnly}, TotalTargets: 1,
		TotalFindingsBySeverity: map[model.Severity]int{model.SeverityHigh: 1}, TopPriorities: []model.Finding{f},
		Targets: []model.TargetSummaryRow{{URL: tg.NormalizedURL, Status: model.TargetOK, ReportSlug: tg.Slug(), FindingsBySev: map[model.Severity]int{model.SeverityHigh: 1}}}}
	if _, err := WriteSummary(dir, sum); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"summary.json", "summary.md", "summary.html"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Error(n)
		}
	}
}
