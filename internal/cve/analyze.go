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
	e    Entry
	rng  string // сработавший диапазон
	cand Candidate
}

// offlineMatches возвращает записи каталога, у которых версия кандидата попадает в затронутый диапазон.
func offlineMatches(c Candidate) []match {
	var out []match
	for _, e := range catalog {
		if e.Product != c.Product {
			continue
		}
		if r, ok := MatchAny(c.Ver, e.Affected); ok {
			out = append(out, match{e: e, rng: r, cand: c})
		}
	}
	return out
}

// Analyze — стадия cve_lookup: по уже собранному TargetReport (services + находки раскрытия версий) строит CVE-находки.
// Новых запросов к целям НЕ делает. Версия «unknown»/пустая/без цифр → компонент пропускается без каких-либо выводов о CVE.
func Analyze(ctx context.Context, rep model.TargetReport, opts Options) Result {
	var res Result
	if !opts.Enabled {
		return res
	}
	opts = opts.withDefaults()
	cands, unknown := Collect(rep)
	res.Candidates = len(cands)
	if len(unknown) > 0 {
		list := unknown
		more := ""
		if len(list) > 8 {
			more = fmt.Sprintf(" и ещё %d", len(list)-8)
			list = list[:8]
		}
		res.Limitations = append(res.Limitations, fmt.Sprintf(
			"сопоставление с CVE пропущено для компонентов с неизвестной версией (%s%s): без версии выводы о CVE не делаются",
			strings.Join(list, ", "), more))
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

	seen := map[string]bool{} // (CVE, product, version)
	var matches []match
	push := func(m match) {
		k := m.e.CVE + "|" + m.cand.Product + "|" + m.cand.Ver.String()
		if seen[k] || m.e.CVE == "" || m.e.CVSS <= 0 || m.e.Vector == "" {
			return // T3: нет CVE/оценки — находка не создаётся
		}
		seen[k] = true
		matches = append(matches, m)
	}
	var onlineFailed, onlineSkipped, onlineTrunc []string
	for _, c := range cands {
		for _, m := range offlineMatches(c) {
			push(m)
		}
		if oc == nil {
			continue
		}
		label := DisplayName(c.Product) + " " + c.Ver.String()
		if onlineCtx.Err() != nil {
			onlineSkipped = append(onlineSkipped, label)
			continue
		}
		es, tr, err := oc.lookup(onlineCtx, c.Product, c.Ver)
		if err != nil {
			if onlineCtx.Err() != nil {
				onlineSkipped = append(onlineSkipped, label)
			} else {
				onlineFailed = append(onlineFailed, fmt.Sprintf("%s (%v)", label, err))
			}
			continue
		}
		if tr {
			onlineTrunc = append(onlineTrunc, label)
		}
		for _, e := range es {
			push(match{e: e, cand: c})
		}
	}
	if opts.Online {
		if len(onlineFailed) > 0 {
			res.Partial = true
			res.Limitations = append(res.Limitations, "онлайн-источник CVE недоступен, использован только оффлайн-каталог: "+strings.Join(onlineFailed, "; "))
		}
		if len(onlineSkipped) > 0 {
			res.Partial = true
			res.Limitations = append(res.Limitations, "онлайн-запросы CVE пропущены из-за исчерпания времени/отмены, использован только оффлайн-каталог: "+strings.Join(onlineSkipped, ", "))
		}
		if len(onlineTrunc) > 0 {
			res.Limitations = append(res.Limitations, fmt.Sprintf("онлайн-выдача ограничена %d CVE с наибольшим CVSS для: %s", maxOnlinePerComp, strings.Join(onlineTrunc, ", ")))
		}
	} else {
		res.Limitations = append(res.Limitations, fmt.Sprintf(
			"сопоставление выполнено по встроенному оффлайн-каталогу (%d CVE): он не полон, отсутствие CVE в отчёте не означает отсутствие уязвимостей; версии из баннеров не учитывают бэкпорт патчей дистрибутивом",
			len(catalog)))
	}

	now := time.Now().UTC()
	for _, m := range matches {
		res.Findings = append(res.Findings, buildFinding(rep, m, now))
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if *a.CVSSv31 != *b.CVSSv31 {
			return *a.CVSSv31 > *b.CVSSv31
		}
		return a.CVE[0] < b.CVE[0]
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

func buildFinding(rep model.TargetReport, m match, now time.Time) model.Finding {
	e, c := m.e, m.cand
	name := DisplayName(c.Product)
	score := e.CVSS
	port := c.Port
	if port == 0 {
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
	desc += " Версия определена пассивно по баннеру/заголовку и сопоставлена с записью CVE; уязвимость активно не проверялась и не подтверждена."

	rationale := fmt.Sprintf("CVSS v3.1 %.1f (%s) → %s по шкале CVSS; статус potential: версия взята из баннера, эксплуатация не проверялась, возможен бэкпорт исправления.", score, sourceLabel(e), sev)
	if e.Note != "" {
		rationale += " Условие: " + e.Note
	}

	evidence := fmt.Sprintf("Обнаружено: %s %s — %s. Затронутый диапазон версий: %s. Вектор: %s. Источник: %s. Ссылка: %s",
		name, c.Version, c.Evidence, ranges, e.Vector, sourceLabel(e), NVDURL(e.CVE))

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
	rec += " До обновления — скрыть версию в баннере/заголовках и ограничить доступ к службе."

	f := model.Finding{
		TargetURL:         rep.Target.NormalizedURL,
		Component:         name,
		Version:           c.Version,
		Port:              port,
		Title:             fmt.Sprintf("%s: %s %s входит в затронутый диапазон версий", e.CVE, name, c.Version),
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
	f.ID = model.MakeFindingID("CVE", f)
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
