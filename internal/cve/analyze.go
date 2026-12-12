package cve

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"rusal-web-audit/internal/model"
)

// Module — имя стадии/модуля в отчёте (поле Module у находок).
const Module = "cve_lookup"

// Result — итог стадии cve_lookup.
type Result struct {
	Findings    []model.Finding
	Limitations []string
	Partial     bool // онлайн-источник недоступен/ошибка — использован мягкий откат на оффлайн-каталог
	Candidates  int  // сколько компонентов с известной версией участвовало в сопоставлении
}

// NVDURL — официальная ссылка на запись CVE в NVD.
func NVDURL(id string) string { return "https://nvd.nist.gov/vuln/detail/" + id }

// CatalogSize — число записей встроенного каталога.
func CatalogSize() int { return len(catalog) }

type match struct {
	e      Entry
	rng    string // сработавший диапазон
	cand   Candidate
	branch bool // версия неполная, но диапазон покрывает всю ветку
}

// offlineMatches возвращает записи каталога, у которых версия кандидата попадает в затронутый диапазон,
// и (для неполной версии) записи, где граница диапазона попадает внутрь ветки — по ним вывод не делается.
func offlineMatches(c Candidate) (out []match, ambiguous []string) {
	for _, e := range catalog {
		if e.Product != c.Product {
			continue
		}
		switch st, r := MatchBranch(c.Product, c.Ver, e.Affected); st {
		case BranchAll:
			out = append(out, match{e: e, rng: r, cand: c, branch: !c.Precise})
		case BranchAmbiguous:
			ambiguous = append(ambiguous, fmt.Sprintf("%s (диапазон %s)", e.CVE, r))
		}
	}
	return out, ambiguous
}

func limitList(list []string, n int) string {
	if len(list) > n {
		return strings.Join(list[:n], ", ") + fmt.Sprintf(" и ещё %d", len(list)-n)
	}
	return strings.Join(list, ", ")
}

type onlineResult struct {
	entries []Entry
	notes   []string
	err     error
}

// Analyze — стадия cve_lookup: по уже собранному TargetReport (services + находки раскрытия версий) строит CVE-находки.
// Новых запросов к целям НЕ делает. Версия «unknown»/пустая/без цифр → компонент пропускается без каких-либо выводов о CVE.
// Одинаковые (product, version) на разных портах дают ОДНУ находку на (product, version, CVE) с перечислением всех
// портов и оснований; разные продукты/версии — отдельные находки. Онлайн-запрос по паре (product, version)
// выполняется не более одного раза за анализ (плюс дисковый кэш между запусками).
func Analyze(ctx context.Context, rep model.TargetReport, opts Options) Result {
	var res Result
	if !opts.Enabled {
		return res
	}
	opts = opts.withDefaults()
	col := Collect(rep)
	cands := col.Cands
	res.Candidates = len(cands)
	if len(col.Unknown) > 0 {
		res.Limitations = append(res.Limitations, fmt.Sprintf(
			"сопоставление с CVE пропущено для компонентов с неизвестной версией (%s): без версии выводы о CVE не делаются",
			limitList(col.Unknown, 8)))
	}
	if len(col.Imprecise) > 0 {
		res.Limitations = append(res.Limitations, fmt.Sprintf(
			"версия указана неполностью (без минорного/patch-номера): %s — недостающие компоненты не считаются нулями; находка создаётся только если затронутый диапазон покрывает всю ветку, онлайн-запросы для таких версий не выполняются",
			limitList(col.Imprecise, 8)))
	}
	if len(col.Unrecognized) > 0 {
		res.Limitations = append(res.Limitations, fmt.Sprintf(
			"версия не распознана или продукт вне покрытия сопоставления CVE: %s — выводы о CVE для них не делаются",
			limitList(col.Unrecognized, 8)))
	}
	if len(cands) == 0 {
		return res
	}

	var oc *onlineClient
	var onlineCtx context.Context
	if opts.Online {
		var cancel context.CancelFunc
		onlineCtx, cancel = context.WithTimeout(ctx, opts.OnlineBudget)
		defer cancel()
		oc = &onlineClient{o: opts, cache: openCache(opts.CachePath)}
	}

	seen := map[string]bool{} // (CVE, product, version, port)
	var matches []match
	push := func(m match) {
		k := fmt.Sprintf("%s|%s|%s|%d", m.e.CVE, m.cand.Product, m.cand.Ver.String(), m.cand.Port)
		if seen[k] || m.e.CVE == "" || m.e.CVSS <= 0 || m.e.Vector == "" {
			return // T3: нет CVE/оценки — находка не создаётся
		}
		seen[k] = true
		matches = append(matches, m)
	}
	memo := map[string]*onlineResult{} // product|version → результат онлайн-запроса (один раз на анализ)
	var onlineFailed, onlineSkipped, onlineNotes, ambiguous, preSkipped, impreciseSkipped []string
	noted := map[string]bool{}
	addOnce := func(list *[]string, s string) {
		if !noted[s] {
			noted[s] = true
			*list = append(*list, s)
		}
	}
	for _, c := range cands {
		label := DisplayName(c.Product) + " " + c.Version
		ms, amb := offlineMatches(c)
		for _, m := range ms {
			push(m)
		}
		if len(amb) > 0 {
			addOnce(&ambiguous, fmt.Sprintf("%s: %s", label, strings.Join(amb, ", ")))
		}
		if oc == nil {
			continue
		}
		if !c.Precise {
			addOnce(&impreciseSkipped, label)
			continue
		}
		if c.Ver.Pre {
			addOnce(&preSkipped, label)
			continue
		}
		key := c.Product + "|" + c.Ver.String()
		r, ok := memo[key]
		if !ok {
			if onlineCtx.Err() != nil {
				r = &onlineResult{err: onlineCtx.Err()}
			} else {
				es, notes, err := oc.lookup(onlineCtx, c.Product, c.Ver)
				r = &onlineResult{entries: es, notes: notes, err: err}
			}
			memo[key] = r
		}
		if r.err != nil {
			if onlineCtx.Err() != nil {
				addOnce(&onlineSkipped, label)
			} else {
				addOnce(&onlineFailed, fmt.Sprintf("%s (%v)", label, r.err))
			}
			continue
		}
		for _, n := range r.notes {
			addOnce(&onlineNotes, n)
		}
		for _, e := range r.entries {
			push(match{e: e, cand: c})
		}
	}
	if len(ambiguous) > 0 {
		res.Limitations = append(res.Limitations, "неполная версия не позволяет однозначно сопоставить CVE (граница затронутого диапазона попадает внутрь ветки) — вывод не делается, требуется точная версия: "+strings.Join(ambiguous, "; "))
	}
	if opts.Online {
		if len(impreciseSkipped) > 0 {
			res.Limitations = append(res.Limitations, "онлайн-запрос CVE не выполнялся для неполных версий (NVD/OSV требуют точную версию, подстановка нулей исказила бы результат): "+strings.Join(impreciseSkipped, ", "))
		}
		if len(preSkipped) > 0 {
			res.Limitations = append(res.Limitations, "онлайн-запрос CVE не выполнялся для пре-релизных версий: точная нормализация для NVD/OSV невозможна, а приведение к стабильной версии (1.2.3-rc1 → 1.2.3) исказило бы результат; использован только оффлайн-каталог: "+strings.Join(preSkipped, ", "))
		}
		if len(onlineFailed) > 0 {
			res.Partial = true
			res.Limitations = append(res.Limitations, "онлайн-источник CVE недоступен, использован только оффлайн-каталог: "+strings.Join(onlineFailed, "; "))
		}
		if len(onlineSkipped) > 0 {
			res.Partial = true
			res.Limitations = append(res.Limitations, "онлайн-запросы CVE пропущены из-за исчерпания времени/отмены, использован только оффлайн-каталог: "+strings.Join(onlineSkipped, ", "))
		}
		res.Limitations = append(res.Limitations, onlineNotes...)
	} else {
		res.Limitations = append(res.Limitations, fmt.Sprintf(
			"сопоставление выполнено по встроенному оффлайн-каталогу (%d CVE): он не полон, отсутствие CVE в отчёте не означает отсутствие уязвимостей; версии из баннеров не учитывают бэкпорт патчей дистрибутивом",
			len(catalog)))
	}

	now := time.Now().UTC()
	for _, g := range groupMatches(matches) {
		res.Findings = append(res.Findings, buildFinding(rep, g, now))
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if *a.CVSSv31 != *b.CVSSv31 {
			return *a.CVSSv31 > *b.CVSSv31
		}
		if a.CVE[0] != b.CVE[0] {
			return a.CVE[0] < b.CVE[0]
		}
		return a.Port < b.Port
	})
	return res
}

func sourceLabel(e Entry) string {
	src := e.Source
	if src == "" {
		src = SourceOffline
	}
	if e.By != "" {
		return fmt.Sprintf("%s; оценка %s", src, e.By)
	}
	return src
}

// group — все совпадения одной CVE для одной пары (product, version) на разных портах цели.
type group struct {
	e  Entry
	ms []match
}

// groupMatches сводит совпадения в группы (CVE, product, version) в порядке первого появления.
func groupMatches(ms []match) []*group {
	idx := map[string]*group{}
	var out []*group
	for _, m := range ms {
		k := m.e.CVE + "|" + m.cand.Product + "|" + m.cand.Ver.String()
		g, ok := idx[k]
		if !ok {
			g = &group{e: m.e}
			idx[k] = g
			out = append(out, g)
		}
		g.ms = append(g.ms, m)
	}
	return out
}

// portsLabel — «порт 443» или «порты 80, 443».
func portsLabel(ports []int) string {
	if len(ports) == 1 {
		return fmt.Sprintf("порт %d", ports[0])
	}
	ss := make([]string, len(ports))
	for i, p := range ports {
		ss[i] = fmt.Sprint(p)
	}
	return "порты " + strings.Join(ss, ", ")
}

// buildFinding строит ОДНУ находку на (product, version, CVE): Port — основной порт цели, если он среди портов
// совпадения, иначе минимальный; в Component и Evidence перечислены все порты и основания.
// ID детерминирован по (цель, product, version, CVE) и не зависит от набора портов — стабилен для Diff.
func buildFinding(rep model.TargetReport, g *group, now time.Time) model.Finding {
	e := g.e
	c := g.ms[0].cand
	name := DisplayName(c.Product)
	score := e.CVSS
	portSet := map[int]bool{}
	var ports []int
	var evs []string
	evSeen := map[string]bool{}
	branch, rng := false, ""
	for _, m := range g.ms {
		p := m.cand.Port
		if p == 0 {
			p = rep.Target.TargetPort
		}
		if !portSet[p] {
			portSet[p] = true
			ports = append(ports, p)
		}
		if ev := strings.TrimSpace(m.cand.Evidence); ev != "" && !evSeen[ev] {
			evSeen[ev] = true
			evs = append(evs, ev)
		}
		if m.branch && !branch {
			branch, rng = true, m.rng
		}
	}
	sort.Ints(ports)
	port := ports[0]
	if portSet[rep.Target.TargetPort] {
		port = rep.Target.TargetPort
	}
	sev := SeverityFromCVSS(score)
	ranges := "определён сервером источника по CPE-соответствию версии"
	if len(e.Affected) > 0 {
		ranges = strings.Join(e.Affected, " ИЛИ ")
	}
	desc := e.Summary
	if e.Note != "" {
		desc += " Условия: " + e.Note
	}
	desc += " Версия определена пассивно (баннер, заголовок, HTML или страница ошибки) и сопоставлена с записью CVE; уязвимость активно не проверялась и не подтверждена."

	rationale := fmt.Sprintf("CVSS v3.1 %.1f (%s) → %s по шкале CVSS; статус potential: версия получена пассивно, эксплуатация не проверялась, возможен бэкпорт исправления.", score, sourceLabel(e), sev)
	if e.Note != "" {
		rationale += " Условие: " + e.Note
	}

	evidence := fmt.Sprintf("Обнаружено: %s %s (%s). Источники: %s. Затронутый диапазон версий: %s. Вектор: %s. Источник оценки: %s. Ссылка: %s",
		name, c.Version, portsLabel(ports), strings.Join(evs, "; "), ranges, e.Vector, sourceLabel(e), NVDURL(e.CVE))
	if branch {
		evidence += fmt.Sprintf(". Версия указана неполностью (%s): диапазон %s покрывает всю ветку %s.x, поэтому вывод не зависит от недостающих компонентов", c.Version, rng, c.Version)
	}

	fix := e.Fixed
	var rec string
	if fix != "" {
		rec = fmt.Sprintf("Обновить %s до исправленной версии: %s. Если пакет установлен из репозитория дистрибутива, версия в баннере может не отражать бэкпорт — сверьте changelog пакета (упоминание %s) и номер сборки.", name, fix, e.CVE)
	} else {
		rec = fmt.Sprintf("Обновить %s до версии, в которой устранена %s (см. %s); если пакет из репозитория дистрибутива — сверьте changelog пакета на бэкпорт исправления.", name, e.CVE, NVDURL(e.CVE))
	}
	if e.Note != "" {
		rec += " Если условие эксплуатации (" + lcFirst(strings.TrimSuffix(e.Note, ".")) + ") не выполняется — риск ниже; это следует подтвердить проверкой конфигурации."
	}
	rec += " До обновления — скрыть версию в баннере/заголовках/разметке и ограничить доступ к службе."

	f := model.Finding{
		TargetURL:         rep.Target.NormalizedURL,
		Component:         fmt.Sprintf("%s %s (%s)", name, c.Version, portsLabel(ports)),
		Version:           c.Version,
		Port:              port,
		Title:             findingTitle(e, name, c.Version),
		Description:       desc,
		Status:            model.StatusPotential,
		Severity:          sev,
		SeverityRationale: rationale,
		CVE:               []string{e.CVE},
		CVSSv31:           &score,
		CVSSVector:        e.Vector,
		CVSSSource:        sourceLabel(e),
		Evidence:          evidence,
		Recommendation:    rec,
		Module:            Module,
		Category:          "cve",
		ObservedAt:        now,
	}
	f.ID = model.MakeID("CVE", rep.Target.NormalizedURL, c.Product, c.Ver.String(), strings.ToUpper(e.CVE))
	return f
}

// lcFirst переводит первую букву в нижний регистр, если слово не аббревиатура.
func lcFirst(s string) string {
	r := []rune(s)
	if len(r) > 1 && unicode.IsUpper(r[0]) && !unicode.IsUpper(r[1]) {
		r[0] = unicode.ToLower(r[0])
	}
	return string(r)
}
