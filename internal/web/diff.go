package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"time"

	"rusal-web-audit/internal/model"
)

// Шаг 8: сравнение двух сохранённых запусков. Читает ТОЛЬКО уже записанные summary.json и <slug>.json из
// <-out>/runs/<id>/ (никаких новых сетевых запросов к целям).

// DiffFinding — краткое представление находки в diff.
type DiffFinding struct {
	ID           string   `json:"id"`
	Title        string   `json:"title"`
	Severity     string   `json:"severity"`
	BaseSeverity string   `json:"base_severity,omitempty"` // для unchanged: критичность в base, если она изменилась
	Status       string   `json:"status"`
	Module       string   `json:"module"`
	Port         int      `json:"port,omitempty"`
	Component    string   `json:"component,omitempty"`
	Version      string   `json:"version,omitempty"`
	CVE          []string `json:"cve,omitempty"`
	CVSS         *float64 `json:"cvss_v31,omitempty"`
	Evidence     string   `json:"evidence,omitempty"`
	Recommend    string   `json:"recommendation,omitempty"`
	// Для changed: что было в base (пусто, если поле не менялось).
	BaseVersion string `json:"base_version,omitempty"`
	BaseTitle   string `json:"base_title,omitempty"`
	// Для unverified: почему нельзя утверждать, что находка исправлена.
	Reason string `json:"reason,omitempty"`
}

// DiffTarget — изменения по одной цели.
type DiffTarget struct {
	URL        string        `json:"url"`
	State      string        `json:"state"` // added | removed | common
	New        []DiffFinding `json:"new"`
	Resolved   []DiffFinding `json:"resolved"`   // исправлено: в head модуль отработал (ok), порт проверялся, находки нет
	Unverified []DiffFinding `json:"unverified"` // не перепроверено: в head нет отчёта / модуль не запускался или не завершился ok / порт не проверялся
	Changed    []DiffFinding `json:"changed"`    // тот же ключ, но изменились критичность, версия или заголовок
	Unchanged  []DiffFinding `json:"unchanged"`
	BaseStatus string        `json:"base_status,omitempty"`
	HeadStatus string        `json:"head_status,omitempty"`
}

// DiffRunInfo — сведения о сравниваемом запуске.
type DiffRunInfo struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	Targets   int       `json:"targets"`
}

// DiffResult — ответ GET /api/diff.
type DiffResult struct {
	Base            DiffRunInfo    `json:"base"`
	Head            DiffRunInfo    `json:"head"`
	AddedTargets    []string       `json:"added_targets"`
	RemovedTargets  []string       `json:"removed_targets"`
	CommonTargets   []string       `json:"common_targets"`
	NewTotal        int            `json:"new_total"`
	ResolvedTotal   int            `json:"resolved_total"`
	UnchangedTotal  int            `json:"unchanged_total"`
	UnverifiedTotal int            `json:"unverified_total"`
	ChangedTotal    int            `json:"changed_total"`
	UnverBySeverity map[string]int `json:"unverified_by_severity"`
	BaseBySeverity  map[string]int `json:"base_by_severity"`
	HeadBySeverity  map[string]int `json:"head_by_severity"`
	DeltaBySeverity map[string]int `json:"delta_by_severity"` // head − base
	NewBySeverity   map[string]int `json:"new_by_severity"`
	ResBySeverity   map[string]int `json:"resolved_by_severity"`
	Targets         []DiffTarget   `json:"targets"`
	Warnings        []string       `json:"warnings,omitempty"`
}

// diffError — ошибка Diff с HTTP-кодом.
type diffError struct {
	Code int
	Msg  string
}

func (e *diffError) Error() string { return e.Msg }

// findingKey — стабильный ключ находки: модуль + ID + порт (для CVE — модуль + ID). Заголовок, версия и критичность в ключ НЕ входят
// (они меняются при обновлении каталога/версии, но это та же проблема) — их изменение показывается как «changed».
func findingKey(f model.Finding) string {
	if f.Module == "cve_lookup" {
		// ID CVE-находки уже детерминирован по (цель, продукт, версия, CVE); порт — «основной» порт группы и может меняться
		return "cve_lookup|" + f.ID
	}
	return fmt.Sprintf("%s|%s|%d", f.Module, f.ID, f.Port)
}

func toDiff(f model.Finding) DiffFinding {
	return DiffFinding{ID: f.ID, Title: f.Title, Severity: string(f.Severity), Status: string(f.Status), Module: f.Module,
		Port: f.Port, Component: f.Component, Version: f.Version, CVE: f.CVE, CVSS: f.CVSSv31, Evidence: f.Evidence, Recommend: f.Recommendation}
}

// dedupFindings убирает повторы по ключу, сохраняя порядок (при повторе остаётся более критичная).
func dedupFindings(in []model.Finding) ([]string, map[string]model.Finding) {
	order := []string{}
	byKey := map[string]model.Finding{}
	// Если под одним ключом лежат разные по смыслу находки (разные заголовки), различаем их заголовком — иначе они слиплись бы.
	titles := map[string]map[string]bool{}
	for _, f := range in {
		k := findingKey(f)
		if titles[k] == nil {
			titles[k] = map[string]bool{}
		}
		titles[k][f.Title] = true
	}
	for _, f := range in {
		k := findingKey(f)
		if len(titles[k]) > 1 && f.Module != "cve_lookup" {
			k += "|" + f.Title
		}
		if old, ok := byKey[k]; ok {
			if f.Severity.Weight() > old.Severity.Weight() {
				byKey[k] = f
			}
			continue
		}
		byKey[k] = f
		order = append(order, k)
	}
	return order, byKey
}

type loadedRun struct {
	info    DiffRunInfo
	targets map[string]*model.TargetReport // по нормализованному URL
	status  map[string]string
	order   []string
}

func (m *RunManager) loadForDiff(id string, warn *[]string) (*loadedRun, error) {
	run, ok := m.Get(id)
	if !ok {
		return nil, &diffError{http.StatusNotFound, "запуск " + id + " не найден"}
	}
	if run.Status == StatusQueued || run.Status == StatusRunning || m.ActiveID() == id {
		return nil, &diffError{http.StatusConflict, "запуск " + id + " ещё не завершён — дождитесь окончания или отмены"}
	}
	sp, err := m.FilePath(id, "summary.json")
	if err != nil {
		return nil, &diffError{http.StatusNotFound, "у запуска " + id + " нет сохранённых отчётов (summary.json отсутствует; статус: " + run.Status + ")"}
	}
	b, err := os.ReadFile(sp)
	var sum model.SummaryReport
	if err != nil || json.Unmarshal(b, &sum) != nil {
		return nil, &diffError{http.StatusNotFound, "summary.json запуска " + id + " не читается"}
	}
	lr := &loadedRun{info: DiffRunInfo{ID: id, Status: run.Status, CreatedAt: run.CreatedAt, Targets: len(sum.Targets)},
		targets: map[string]*model.TargetReport{}, status: map[string]string{}}
	for _, row := range sum.Targets {
		if _, dup := lr.status[row.URL]; dup {
			continue
		}
		lr.order = append(lr.order, row.URL)
		lr.status[row.URL] = row.Status
		p, err := m.FilePath(id, row.ReportSlug+".json")
		if err != nil {
			*warn = append(*warn, fmt.Sprintf("запуск %s: отчёт цели %s не найден — находки цели считаются пустыми", id, row.URL))
			continue
		}
		tb, err := os.ReadFile(p)
		var tr model.TargetReport
		if err != nil || json.Unmarshal(tb, &tr) != nil {
			*warn = append(*warn, fmt.Sprintf("запуск %s: отчёт цели %s не читается — находки цели считаются пустыми", id, row.URL))
			continue
		}
		lr.targets[row.URL] = &tr
	}
	return lr, nil
}

// Diff сравнивает два завершённых запуска. base — «было», head — «стало».
func (m *RunManager) Diff(baseID, headID string) (*DiffResult, error) {
	if !runIDRe.MatchString(baseID) || !runIDRe.MatchString(headID) {
		return nil, &diffError{http.StatusBadRequest, "base и head: недопустимый идентификатор запуска"}
	}
	res := &DiffResult{AddedTargets: []string{}, RemovedTargets: []string{}, CommonTargets: []string{}, Targets: []DiffTarget{},
		BaseBySeverity: map[string]int{}, HeadBySeverity: map[string]int{}, DeltaBySeverity: map[string]int{},
		NewBySeverity: map[string]int{}, ResBySeverity: map[string]int{}, UnverBySeverity: map[string]int{}}
	var warns []string
	base, err := m.loadForDiff(baseID, &warns)
	if err != nil {
		return nil, err
	}
	head, err := m.loadForDiff(headID, &warns)
	if err != nil {
		return nil, err
	}
	res.Base, res.Head = base.info, head.info
	seen := map[string]bool{}
	var all []string
	for _, u := range append(append([]string{}, base.order...), head.order...) {
		if !seen[u] {
			seen[u] = true
			all = append(all, u)
		}
	}
	sort.Strings(all)
	for _, u := range all {
		_, inB := base.status[u]
		_, inH := head.status[u]
		dt := DiffTarget{URL: u, New: []DiffFinding{}, Resolved: []DiffFinding{}, Unverified: []DiffFinding{}, Changed: []DiffFinding{}, Unchanged: []DiffFinding{},
			BaseStatus: base.status[u], HeadStatus: head.status[u]}
		switch {
		case inB && inH:
			dt.State = "common"
			res.CommonTargets = append(res.CommonTargets, u)
		case inH:
			dt.State = "added"
			res.AddedTargets = append(res.AddedTargets, u)
		default:
			dt.State = "removed"
			res.RemovedTargets = append(res.RemovedTargets, u)
		}
		var bf, hf []model.Finding
		if t := base.targets[u]; t != nil {
			bf = t.Findings
		}
		if t := head.targets[u]; t != nil {
			hf = t.Findings
		}
		bOrder, bMap := dedupFindings(bf)
		hOrder, hMap := dedupFindings(hf)
		for _, k := range bOrder {
			res.BaseBySeverity[string(bMap[k].Severity)]++
		}
		for _, k := range hOrder {
			res.HeadBySeverity[string(hMap[k].Severity)]++
		}
		for _, k := range hOrder {
			f := hMap[k]
			if old, ok := bMap[k]; ok {
				d := toDiff(f)
				changed := false
				if old.Severity != f.Severity {
					d.BaseSeverity = string(old.Severity)
					changed = true
				}
				if old.Version != f.Version {
					d.BaseVersion = old.Version
					changed = true
				}
				if old.Title != f.Title {
					d.BaseTitle = old.Title
					changed = true
				}
				if changed {
					dt.Changed = append(dt.Changed, d)
				} else {
					dt.Unchanged = append(dt.Unchanged, d)
				}
			} else {
				dt.New = append(dt.New, toDiff(f))
				res.NewBySeverity[string(f.Severity)]++
			}
		}
		for _, k := range bOrder {
			if _, ok := hMap[k]; !ok {
				bfd := bMap[k]
				if reason := headNotVerified(head.targets[u], dt.State, bfd); reason != "" {
					d := toDiff(bfd)
					d.Reason = reason
					dt.Unverified = append(dt.Unverified, d)
					res.UnverBySeverity[string(bfd.Severity)]++
				} else {
					dt.Resolved = append(dt.Resolved, toDiff(bfd))
					res.ResBySeverity[string(bfd.Severity)]++
				}
			}
		}
		res.NewTotal += len(dt.New)
		res.ResolvedTotal += len(dt.Resolved)
		res.UnchangedTotal += len(dt.Unchanged)
		res.UnverifiedTotal += len(dt.Unverified)
		res.ChangedTotal += len(dt.Changed)
		res.Targets = append(res.Targets, dt)
	}
	for _, s := range model.AllSeverities {
		k := string(s)
		// все уровни присутствуют в ответе (в т.ч. нулевые) — фронтенду не нужны проверки на отсутствие ключа
		res.BaseBySeverity[k] += 0
		res.HeadBySeverity[k] += 0
		res.NewBySeverity[k] += 0
		res.ResBySeverity[k] += 0
		res.UnverBySeverity[k] += 0
		res.DeltaBySeverity[k] = res.HeadBySeverity[k] - res.BaseBySeverity[k]
	}
	res.Warnings = warns
	return res, nil
}

// headNotVerified: пустая строка — отсутствие находки в head доказано (можно считать исправленной);
// иначе — причина, по которой утверждать «исправлено» нельзя.
func headNotVerified(head *model.TargetReport, state string, f model.Finding) string {
	if state == "removed" {
		return "цель отсутствует в head-запуске"
	}
	if head == nil {
		return "отчёт цели в head отсутствует или не читается"
	}
	if head.Status == model.TargetFailed {
		return "цель в head завершилась со статусом failed"
	}
	var cr *model.CheckResult
	for i := range head.CheckResults {
		if head.CheckResults[i].Module == f.Module {
			cr = &head.CheckResults[i]
			break
		}
	}
	if cr == nil {
		return "модуль " + f.Module + " не запускался в head"
	}
	if cr.Status != model.CheckOK {
		return "модуль " + f.Module + " в head завершился со статусом " + cr.Status
	}
	if f.Module == "cve_lookup" && head.Status != model.TargetOK {
		return "CVE зависят от версий из других модулей, а в head статус цели " + head.Status
	}
	if f.Port != 0 && len(head.Target.AllowedPorts) > 0 {
		found := false
		for _, p := range head.Target.AllowedPorts {
			if p == f.Port {
				found = true
				break
			}
		}
		if !found {
			return fmt.Sprintf("порт %d не проверялся в head", f.Port)
		}
	}
	return ""
}

func (s *server) handleDiff(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	base, head := q.Get("base"), q.Get("head")
	if base == "" || head == "" {
		writeErr(w, http.StatusBadRequest, "нужны параметры base и head (идентификаторы запусков)")
		return
	}
	res, err := s.m.Diff(base, head)
	if err != nil {
		var de *diffError
		if errors.As(err, &de) {
			writeErr(w, de.Code, de.Msg)
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
