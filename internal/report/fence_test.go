package report

import (
	"strings"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
)

func TestMarkdownFenceSurvivesTildesInEvidence(t *testing.T) {
	ev := "banner\n~~~\n# inject\n~~~~~\nend"
	f := model.Finding{ID: "X", Title: "T", Severity: model.SeverityLow, Status: model.StatusConfirmed, Evidence: ev, Module: "m", ObservedAt: time.Now()}
	md := TargetMarkdown(model.TargetReport{
		Target:        model.Target{NormalizedURL: "http://a.example.com/"},
		Findings:      []model.Finding{f},
		SummaryCounts: map[model.Severity]int{},
	})
	// самая длинная серия в тексте — 5 «~», значит разделитель должен быть минимум из 6.
	fence := strings.Repeat("~", 6) + "text\n"
	if !strings.Contains(md, fence+ev+"\n"+strings.Repeat("~", 6)+"\n") {
		t.Errorf("разделитель не удлинён:\n%s", md)
	}
	if got := fenced("plain"); got != "~~~text\nplain\n~~~\n" {
		t.Errorf("обычный случай изменился: %q", got)
	}
}
