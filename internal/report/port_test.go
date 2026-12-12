package report

import (
	"os"
	"strings"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
)

func TestMarkdownAndHTMLShowFindingPort(t *testing.T) {
	mk := func(port int) model.TargetReport {
		return model.TargetReport{
			Target:        model.Target{NormalizedURL: "https://a.example.com/", Host: "a.example.com", TargetPort: 443},
			Findings:      []model.Finding{{ID: "X", Title: "T", Component: "TLS-сертификат", Port: port, Severity: model.SeverityLow, Status: model.StatusConfirmed, Module: "tls_audit", ObservedAt: time.Now()}},
			SummaryCounts: map[model.Severity]int{},
		}
	}
	if md := TargetMarkdown(mk(8443)); !strings.Contains(md, "TLS-сертификат · порт 8443") {
		t.Errorf("в Markdown нет порта:\n%s", md)
	}
	if md := TargetMarkdown(mk(0)); strings.Contains(md, "· порт") {
		t.Errorf("порт 0 не должен выводиться:\n%s", md)
	}
	files, err := WriteTarget(t.TempDir(), mk(8443))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range files {
		if strings.HasSuffix(f, ".html") {
			b, rerr := os.ReadFile(f)
			if rerr != nil {
				t.Fatal(rerr)
			}
			found = strings.Contains(string(b), "порт 8443")
		}
	}
	if !found {
		t.Error("в HTML нет порта")
	}
}

func TestPortFilterText(t *testing.T) {
	url := portFilterText(model.PortFilter{Mode: model.PortModeURLOnly})
	if strings.Contains(url, "url_only") || strings.Contains(url, "только") || !strings.Contains(url, "порт из URL") {
		t.Errorf("url: %q", url)
	}
	csv := portFilterText(model.PortFilter{Mode: model.PortModeURLOnly, CSVPorts: true})
	if !strings.Contains(csv, "списка целей") || strings.Contains(csv, "url_only") {
		t.Errorf("csv: %q", csv)
	}
	if c := portFilterText(model.PortFilter{Mode: model.PortModeCustom, Raw: "80,443", Ports: []int{80, 443}}); !strings.Contains(c, "80,443") {
		t.Errorf("custom: %q", c)
	}
	sum := model.SummaryReport{GeneratedAt: time.Now(), PortFilter: model.PortFilter{Mode: model.PortModeURLOnly, CSVPorts: true}}
	if md := SummaryMarkdown(sum); !strings.Contains(md, "списка целей") {
		t.Errorf("в сводном Markdown нет текста про порты из списка:\n%s", md)
	}
}
