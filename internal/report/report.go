// Package report формирует отчёты по целям и сводный отчёт (JSON, Markdown, HTML).
package report

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"rusal-web-audit/internal/model"
)

//go:embed templates/*.tmpl
var tmplFS embed.FS

var funcs = template.FuncMap{
	"sevs":       func() []model.Severity { return model.AllSeverities },
	"count":      func(m map[model.Severity]int, s model.Severity) int { return m[s] },
	"join":       strings.Join,
	"ints":       joinInts,
	"ver":        verLabel,
	"cvss":       cvssText,
	"cveLinks":   cveLinksHTML,
	"portNote":   portSuffix,
	"statusT":    targetStatusLabel,
	"fmtTime":    fmtTime,
	"portFilter": portFilterText,
}

var (
	targetTmpl  = template.Must(template.New("target.html.tmpl").Funcs(funcs).ParseFS(tmplFS, "templates/common.tmpl", "templates/target.html.tmpl"))
	summaryTmpl = template.Must(template.New("summary.html.tmpl").Funcs(funcs).ParseFS(tmplFS, "templates/common.tmpl", "templates/summary.html.tmpl"))
)

func fmtTime(t time.Time) string {
	return t.In(time.FixedZone("UTC+7", 7*3600)).Format("02.01.2006 15:04:05 (UTC+7)")
}

// verLabel — человекочитаемая версия: unknown/пусто → «неизвестна».
func verLabel(v string) string {
	if v == "" || v == "unknown" {
		return "неизвестна"
	}
	return v
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ", ")
}

var cveIDRe = regexp.MustCompile("^CVE-\\d{4}-\\d{4,}$")

const nvdBase = "https://nvd.nist.gov/vuln/detail/"

// cveLinksHTML — список CVE со ссылками на NVD (ссылка строится только для строго валидного идентификатора).
func cveLinksHTML(ids []string) template.HTML {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		if cveIDRe.MatchString(id) {
			parts = append(parts, `<a href="`+nvdBase+id+`" rel="noopener noreferrer">`+id+"</a>")
		} else {
			parts = append(parts, template.HTMLEscapeString(id))
		}
	}
	return template.HTML(strings.Join(parts, ", "))
}

// cveLinksMD — то же для Markdown.
func cveLinksMD(ids []string) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		if cveIDRe.MatchString(id) {
			parts = append(parts, "["+id+"]("+nvdBase+id+")")
		} else {
			parts = append(parts, id)
		}
	}
	return strings.Join(parts, ", ")
}

func cvssText(f model.Finding) string {
	if f.CVSSv31 != nil {
		src := f.CVSSSource
		if src == "" {
			src = "источник не указан"
		}
		return fmt.Sprintf("%.1f (%s)", *f.CVSSv31, src)
	}
	return "не присваивается (нет CVE); критичность — по документированной шкале"
}

func targetStatusLabel(s string) string {
	switch s {
	case model.TargetOK:
		return "выполнено"
	case model.TargetPartial:
		return "частично"
	case model.TargetFailed:
		return "ошибка"
	}
	return s
}

func portFilterText(pf model.PortFilter) string {
	if pf.Mode == model.PortModeCustom {
		return fmt.Sprintf("custom: %s (%d портов + порт из URL)", pf.Raw, len(pf.Ports))
	}
	if pf.CSVPorts {
		return "порты из списка целей (колонки http_port, https_port, extra_port) и порт из URL; флаг -ports не задан"
	}
	return "порт из URL (80 для http, 443 для https); флаг -ports не задан, в списке целей нет дополнительных портов"
}

// WriteTarget пишет <slug>.json/.md/.html в dir и возвращает пути файлов.
func WriteTarget(dir string, tr model.TargetReport) ([]string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	slug := tr.Target.Slug()
	js, err := json.MarshalIndent(tr, "", "  ")
	if err != nil {
		return nil, err
	}
	var hb bytes.Buffer
	if err := targetTmpl.ExecuteTemplate(&hb, "target.html.tmpl", tr); err != nil {
		return nil, fmt.Errorf("html: %w", err)
	}
	return writeAll(dir, map[string][]byte{
		slug + ".json": js,
		slug + ".md":   []byte(TargetMarkdown(tr)),
		slug + ".html": hb.Bytes(),
	})
}

// WriteSummary пишет summary.json/.md/.html.
func WriteSummary(dir string, s model.SummaryReport) ([]string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	js, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	var hb bytes.Buffer
	if err := summaryTmpl.ExecuteTemplate(&hb, "summary.html.tmpl", s); err != nil {
		return nil, fmt.Errorf("html: %w", err)
	}
	return writeAll(dir, map[string][]byte{
		"summary.json": js,
		"summary.md":   []byte(SummaryMarkdown(s)),
		"summary.html": hb.Bytes(),
	})
}

func writeAll(dir string, files map[string][]byte) ([]string, error) {
	names := []string{}
	for n := range files {
		names = append(names, n)
	}
	// стабильный порядок: json, md, html
	order := func(n string) int {
		switch filepath.Ext(n) {
		case ".json":
			return 0
		case ".md":
			return 1
		}
		return 2
	}
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if order(names[j]) < order(names[i]) {
				names[i], names[j] = names[j], names[i]
			}
		}
	}
	var paths []string
	for _, n := range names {
		p := filepath.Join(dir, n)
		if err := writeFileAtomic(p, files[n]); err != nil {
			return paths, err
		}
		paths = append(paths, p)
	}
	return paths, nil
}

// writeFileAtomic пишет во временный файл рядом, сбрасывает на диск и переименовывает: при сбое/убийстве процесса
// остаётся либо старая версия файла, либо новая целиком, но не обрезанный отчёт.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// WriteBatch записывает отчёты по целям и (при withSummary) сводку. Ошибка записи одного отчёта НЕ прерывает запись
// остальных отчётов и сводки: все ошибки собираются и возвращаются, а также явно фиксируются в Limitations сводки.
func WriteBatch(dir string, reports []model.TargetReport, summary *model.SummaryReport, withSummary bool, logf func(string, ...any)) []error {
	var errs []error
	for _, r := range reports {
		paths, err := WriteTarget(dir, r)
		if err != nil {
			errs = append(errs, fmt.Errorf("отчёт цели %s: %w", r.Target.NormalizedURL, err))
			if summary != nil {
				summary.Limitations = append(summary.Limitations, fmt.Sprintf("не удалось записать отчёт цели %s: %v", r.Target.NormalizedURL, err))
			}
			continue
		}
		if logf != nil {
			logf("[отчёт] %s -> %v", r.Target.NormalizedURL, paths)
		}
	}
	if withSummary && summary != nil {
		paths, err := WriteSummary(dir, *summary)
		if err != nil {
			errs = append(errs, fmt.Errorf("сводный отчёт: %w", err))
		} else if logf != nil {
			logf("[сводка] %v", paths)
		}
	}
	return errs
}

func cell(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "|", "\\|")
}

func sevLine(m map[model.Severity]int) string {
	parts := []string{}
	for _, s := range model.AllSeverities {
		parts = append(parts, fmt.Sprintf("%s: %d", s.Label(), m[s]))
	}
	return strings.Join(parts, " · ")
}

// fenced оборачивает текст в code fence, длина разделителя больше любой серии «~» в тексте.
func fenced(s string) string {
	longest, cur := 0, 0
	for _, r := range s {
		if r == '~' {
			cur++
			if cur > longest {
				longest = cur
			}
		} else {
			cur = 0
		}
	}
	n := 3
	if longest >= n {
		n = longest + 1
	}
	f := strings.Repeat("~", n)
	return f + "text\n" + s + "\n" + f + "\n"
}

func writeFinding(b *strings.Builder, f model.Finding) {
	ver := ""
	if f.Version != "" {
		ver = " " + f.Version
	}
	fmt.Fprintf(b, "### [%s] %s\n\n", f.Severity.Label(), f.Title)
	fmt.Fprintf(b, "- **ID:** %s · **Статус:** %s · **Модуль:** %s\n", f.ID, f.Status.Label(), f.Module)
	fmt.Fprintf(b, "- **Компонент:** %s%s%s\n", f.Component, ver, portSuffix(f))
	fmt.Fprintf(b, "- **Описание:** %s\n", f.Description)
	fmt.Fprintf(b, "- **Критичность:** %s. %s\n", f.Severity.Label(), f.SeverityRationale)
	if len(f.CVE) > 0 {
		fmt.Fprintf(b, "- **CVE:** %s\n", cveLinksMD(f.CVE))
	}
	fmt.Fprintf(b, "- **CVSS v3.1:** %s\n", cvssText(f))
	if f.CVSSVector != "" {
		fmt.Fprintf(b, "- **Вектор CVSS:** %s\n", f.CVSSVector)
	}
	fmt.Fprintf(b, "- **Рекомендация:** %s\n\n", f.Recommendation)
	b.WriteString("Свидетельство:\n\n" + fenced(f.Evidence) + "\n")
}

// TargetMarkdown — Markdown-отчёт по цели.
func TargetMarkdown(tr model.TargetReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Отчёт по цели: %s\n\n", tr.Target.NormalizedURL)
	fmt.Fprintf(&b, "- **Статус сканирования:** %s\n", targetStatusLabel(tr.Status))
	fmt.Fprintf(&b, "- **Начало:** %s · **Длительность:** %d мс\n", fmtTime(tr.StartedAt), tr.DurationMs)
	fmt.Fprintf(&b, "- **Хост / порт цели:** %s / %d\n", tr.Target.Host, tr.Target.TargetPort)
	fmt.Fprintf(&b, "- **Разрешённые порты:** %s\n", joinInts(tr.Target.AllowedPorts))
	fmt.Fprintf(&b, "- **Модули:** %s\n\n", strings.Join(tr.ChecksExecuted, ", "))
	fmt.Fprintf(&b, "## Сводка\n\n%s\n\n", sevLine(tr.SummaryCounts))
	b.WriteString("## Обнаруженные службы\n\n")
	if len(tr.Services) == 0 {
		b.WriteString("Службы не обнаружены.\n\n")
	} else {
		b.WriteString("| Порт | Протокол | Служба | Версия | Основание | Состояние |\n|---|---|---|---|---|---|\n")
		for _, s := range tr.Services {
			v := verLabel(s.Version)
			fmt.Fprintf(&b, "| %d | %s | %s | %s | %s | %s |\n", s.Port, s.Protocol, cell(s.Service), cell(v), cell(s.Basis), s.State)
		}
		b.WriteString("\n")
	}
	if len(tr.Components) > 0 {
		b.WriteString("## Компоненты ПО (пассивно, по уже полученным ответам)\n\n| Порт | Компонент | Версия | Источник | Основание |\n|---|---|---|---|---|\n")
		for _, c := range tr.Components {
			fmt.Fprintf(&b, "| %d | %s | %s | %s | %s |\n", c.Port, cell(c.Product), cell(c.Version), cell(c.Kind), cell(c.Basis))
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "## Находки (%d)\n\n", len(tr.Findings))
	if len(tr.Findings) == 0 {
		b.WriteString("Находок нет.\n\n")
	}
	for _, f := range tr.Findings {
		writeFinding(&b, f)
	}
	b.WriteString("## Ограничения и ошибки\n\n")
	if len(tr.Limitations) == 0 {
		b.WriteString("Ограничений не зафиксировано.\n\n")
	}
	for _, l := range tr.Limitations {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	b.WriteString("\n## Результаты модулей\n\n| Модуль | Статус | Находок | Время, мс | Примечание |\n|---|---|---|---|---|\n")
	for _, c := range tr.CheckResults {
		note := c.Limitation
		if c.Error != "" {
			note = c.Error
		}
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %s |\n", c.Module, c.Status, len(c.Findings), c.DurationMs, cell(note))
	}
	b.WriteString("\n---\nОтчёт сформирован детерминированными алгоритмами без облачных ИИ-сервисов; безопасный режим (без эксплуатации, подбора паролей и нагрузки).\n")
	return b.String()
}

// SummaryMarkdown — Markdown сводного отчёта.
func SummaryMarkdown(s model.SummaryReport) string {
	var b strings.Builder
	b.WriteString("# Сводный отчёт сканирования\n\n")
	fmt.Fprintf(&b, "- **Источник:** %s\n- **Сформирован:** %s\n", s.SourceFile, fmtTime(s.GeneratedAt))
	fmt.Fprintf(&b, "- **Целей:** %d (просканировано: %d, не удалось: %d)\n", s.TotalTargets, s.SucceededTargets, s.FailedTargets)
	fmt.Fprintf(&b, "- **Фильтр портов:** %s\n\n", portFilterText(s.PortFilter))
	fmt.Fprintf(&b, "## Общая разбивка по критичности\n\n%s\n\n", sevLine(s.TotalFindingsBySeverity))
	b.WriteString("## Результаты по сервисам\n\n| URL | Статус | Службы | Крит. | Выс. | Сред. | Низк. | Инфо | Отчёт |\n|---|---|---|---|---|---|---|---|---|\n")
	for _, t := range s.Targets {
		svcs := []string{}
		for _, sv := range t.Services {
			x := fmt.Sprintf("%d/%s %s", sv.Port, sv.Protocol, sv.Service)
			x += " (" + verLabel(sv.Version) + ")"
			svcs = append(svcs, x)
		}
		sv := "—"
		if len(svcs) > 0 {
			sv = strings.Join(svcs, "; ")
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %d | %d | %d | %d | [html](%s.html) |\n", cell(t.URL), targetStatusLabel(t.Status), cell(sv),
			t.FindingsBySev[model.SeverityCritical], t.FindingsBySev[model.SeverityHigh], t.FindingsBySev[model.SeverityMedium],
			t.FindingsBySev[model.SeverityLow], t.FindingsBySev[model.SeverityInfo], t.ReportSlug)
	}
	b.WriteString("\n## Приоритеты устранения\n\n")
	if len(s.TopPriorities) == 0 {
		b.WriteString("Находок, требующих устранения, не выявлено.\n\n")
	}
	for i, f := range s.TopPriorities {
		fmt.Fprintf(&b, "%d. **[%s] %s** — %s (%s). Что сделать: %s\n", i+1, f.Severity.Label(), f.Title, f.TargetURL, f.Status.Label(), f.Recommendation)
	}
	b.WriteString("\n## Ограничения\n\n")
	for _, l := range s.Limitations {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	return b.String()
}

// portSuffix — " · порт N", если находка привязана к порту.
func portSuffix(f model.Finding) string {
	if f.Port > 0 && !strings.Contains(f.Component, fmt.Sprintf("порт %d", f.Port)) {
		return fmt.Sprintf(" · порт %d", f.Port)
	}
	return ""
}
