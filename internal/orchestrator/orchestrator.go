// Package orchestrator запускает модули проверок по целям и собирает отчёты.
package orchestrator

import (
	"context"
	"crypto/x509"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"rusal-web-audit/internal/checks"
	"rusal-web-audit/internal/cve"
	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/ratelimit"
)

// Config — параметры оркестратора.
type Config struct {
	Registry       *checks.Registry // nil -> checks.DefaultRegistry()
	RequestTimeout time.Duration    // таймаут одного запроса (передаётся модулям)
	ModuleTimeout  time.Duration    // жёсткий таймаут на модуль целиком (по умолчанию 3*RequestTimeout)
	RPS            float64          // лимит запросов в секунду НА ХОСТ (в RunBatch общий для всех целей хоста); EffectiveRPS: <=0 -> DefaultRPS, > MaxRPS -> MaxRPS
	Concurrency    int              // сколько целей одновременно (по умолчанию 3)
	UserAgent      string
	PortFilter     model.PortFilter // попадает в сводный отчёт
	Logf           func(format string, args ...any)
	// OnReport вызывается из горутины цели сразу после завершения цели (может вызываться параллельно) — для инкрементального
	// сохранения: при аварийном завершении процесса уже готовые отчёты остаются на диске.
	OnReport func(model.TargetReport)
	// CVE — настройки стадии cve_lookup (пост-обработка после всех проверок; нулевое значение = выключено).
	// Онлайн-режим отправляет наружу строго (product, version) — никаких данных о целях.
	CVE cve.Options
	// RootCAs — доверенные корни TLS (системные + сертификаты из -ca-file); nil — системное хранилище.
	RootCAs *x509.CertPool
	// CAFile — путь к PEM-файлу дополнительного доверенного CA (для сведений).
	CAFile string
	// Progress — необязательный обработчик событий хода сканирования (Web UI). Вызывается из разных горутин,
	// должен быть потокобезопасным и быстрым. Сканирование он не меняет.
	Progress func(ProgressEvent)
}

// Виды событий ProgressEvent.
const (
	ProgressTargetStart = "target_start"
	ProgressModuleStart = "module_start"
	ProgressModuleDone  = "module_done"
	ProgressTargetDone  = "target_done"
)

// ProgressEvent — событие хода сканирования (без сетевых данных: только имена, статусы и счётчики).
type ProgressEvent struct {
	Kind       string `json:"kind"`
	Target     string `json:"target"` // нормализованный URL
	Slug       string `json:"slug"`
	Module     string `json:"module,omitempty"`
	Status     string `json:"status,omitempty"` // модуль: ok|partial|error|skipped; цель: ok|partial|failed
	Findings   int    `json:"findings"`
	Services   int    `json:"services"`
	DurationMs int64  `json:"duration_ms"`
}

func (c Config) emit(e ProgressEvent) {
	if c.Progress != nil {
		c.Progress(e)
	}
}

// Жёсткий потолок частоты запросов (требование пользователя, Шаг 4.1): не более 2 запросов в секунду на хост.
const (
	MaxRPS     = 2.0
	DefaultRPS = 2.0
)

// ValidateRPS — единая строгая проверка запрошенной скорости (CLI, Web UI, библиотечные вызовы):
// допустимо только конечное число из (0, MaxRPS]. NaN, ±Inf, <= 0 и > MaxRPS — ошибка.
func ValidateRPS(rps float64) error {
	if math.IsNaN(rps) || math.IsInf(rps, 0) || rps <= 0 || rps > MaxRPS {
		return fmt.Errorf("rps должен быть конечным числом в диапазоне (0, %g] — жёсткий потолок %g запроса/с на хост", MaxRPS, MaxRPS)
	}
	return nil
}

// EffectiveRPS приводит запрошенный RPS к допустимому и НИКОГДА не возвращает NaN/0/значение выше потолка:
// NaN и <= 0 -> DefaultRPS, > MaxRPS (включая +Inf) -> MaxRPS. Строгая проверка входа — ValidateRPS.
func EffectiveRPS(rps float64) float64 {
	if math.IsNaN(rps) || rps <= 0 {
		return DefaultRPS
	}
	if rps > MaxRPS {
		return MaxRPS
	}
	return rps
}

func (c Config) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

func (c Config) withDefaults() Config {
	if c.Registry == nil {
		c.Registry = checks.DefaultRegistry()
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 10 * time.Second
	}
	if c.ModuleTimeout <= 0 {
		c.ModuleTimeout = 3 * c.RequestTimeout
	}
	if c.Concurrency <= 0 {
		c.Concurrency = 3
	}
	if c.PortFilter.Mode == "" {
		c.PortFilter.Mode = model.PortModeURLOnly
	}
	c.RPS = EffectiveRPS(c.RPS)
	return c
}

func joinLimitation(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// RunTarget запускает все зарегистрированные модули параллельно и собирает отчёт.
// Ошибка одного модуля не ломает отчёт: она фиксируется в CheckResults и Limitations.
func RunTarget(ctx context.Context, target model.Target, cfg Config) model.TargetReport {
	return runTarget(ctx, target, cfg, nil)
}

// runTarget — реализация RunTarget; lim — общий лимитер хоста (nil — создать новый на цель).
func runTarget(ctx context.Context, target model.Target, cfg Config, lim *ratelimit.Limiter) model.TargetReport {
	cfg = cfg.withDefaults()
	if lim == nil {
		lim = ratelimit.New(cfg.RPS)
	}
	started := time.Now()
	mods := cfg.Registry.All()
	cfg.logf("[старт] %s (порты: %v, модулей: %d)", target.NormalizedURL, target.AllowedPorts, len(mods))
	slug := target.Slug()
	cfg.emit(ProgressEvent{Kind: ProgressTargetStart, Target: target.NormalizedURL, Slug: slug})

	ccfg := checks.Config{Timeout: cfg.RequestTimeout, Limiter: lim, UserAgent: cfg.UserAgent, RootCAs: cfg.RootCAs, CAFile: cfg.CAFile}
	results := make([]model.CheckResult, len(mods))
	var wg sync.WaitGroup
	for i, m := range mods {
		wg.Add(1)
		go func(i int, m checks.Check) {
			defer wg.Done()
			cfg.emit(ProgressEvent{Kind: ProgressModuleStart, Target: target.NormalizedURL, Slug: slug, Module: m.Name(), Status: "running"})
			rej0 := lim.PauseRejections()
			results[i] = runModule(ctx, m, target, ccfg, cfg.ModuleTimeout)
			if n := lim.PauseRejections() - rej0; n > 0 {
				// Сервер потребовал паузу (Retry-After), которая не укладывается в бюджет: часть запросов НЕ выполнена,
				// поэтому «чистый» результат модуля нельзя считать полным — фиксируем ограничение вместо ложного вывода.
				if results[i].Status == model.CheckOK {
					results[i].Status = model.CheckPartial
				}
				results[i].Limitation = joinLimitation(results[i].Limitation, fmt.Sprintf(
					"сервер потребовал паузу Retry-After (HTTP 429), не укладывающуюся в допустимый бюджет (%s) или таймаут модуля: не выполнено запросов — %d; результаты модуля неполные, отсутствие находок не означает отсутствие проблемы",
					ratelimit.MaxRetryAfter, n))
			}
			cfg.emit(ProgressEvent{Kind: ProgressModuleDone, Target: target.NormalizedURL, Slug: slug, Module: m.Name(), Status: results[i].Status,
				Findings: len(results[i].Findings), Services: len(results[i].Services), DurationMs: results[i].DurationMs})
			cfg.logf("[модуль] %s: %s -> %s (находок: %d, %d мс)", target.NormalizedURL, m.Name(), results[i].Status, len(results[i].Findings), results[i].DurationMs)
		}(i, m)
	}
	wg.Wait()

	rep := model.TargetReport{
		Target:         target,
		StartedAt:      started.UTC(),
		ChecksExecuted: []string{},
		CheckResults:   results,
		Services:       []model.ServiceInfo{},
		Findings:       []model.Finding{},
		Limitations:    []string{},
		SummaryCounts:  map[model.Severity]int{},
	}
	var all []model.Finding
	okish := 0
	problems := 0
	svcIdx := map[string]int{}
	compSeen := map[string]bool{}
	for _, r := range results {
		rep.ChecksExecuted = append(rep.ChecksExecuted, r.Module)
		all = append(all, r.Findings...)
		for _, c := range r.Components {
			k := fmt.Sprintf("%d|%s|%s|%s", c.Port, strings.ToLower(c.Product), c.Version, c.Basis)
			if compSeen[k] {
				continue
			}
			compSeen[k] = true
			rep.Components = append(rep.Components, c)
		}
		for _, s := range r.Services {
			if s.Version == "" {
				s.Version = "unknown"
			}
			k := fmt.Sprintf("%d/%s", s.Port, s.Protocol)
			if i, ok := svcIdx[k]; ok {
				rep.Services[i] = mergeService(rep.Services[i], s)
				continue
			}
			svcIdx[k] = len(rep.Services)
			rep.Services = append(rep.Services, s)
		}
		sort.SliceStable(rep.Services, func(i, j int) bool {
			if rep.Services[i].Port != rep.Services[j].Port {
				return rep.Services[i].Port < rep.Services[j].Port
			}
			return rep.Services[i].Protocol < rep.Services[j].Protocol
		})
		switch r.Status {
		case model.CheckOK, model.CheckPartial:
			okish++
		}
		if r.Status != model.CheckOK {
			problems++
		}
		switch {
		case r.Error != "":
			rep.Limitations = append(rep.Limitations, fmt.Sprintf("%s: ошибка — %s", r.Module, r.Error))
		case r.Limitation != "":
			rep.Limitations = append(rep.Limitations, fmt.Sprintf("%s: %s", r.Module, r.Limitation))
		case r.Status != model.CheckOK:
			rep.Limitations = append(rep.Limitations, fmt.Sprintf("%s: модуль завершился со статусом %q", r.Module, r.Status))
		}
	}
	if len(mods) == 0 {
		rep.Limitations = append(rep.Limitations, "не зарегистрировано ни одного модуля проверок")
	}
	// Стадия cve_lookup: пост-обработка по уже собранным services/находкам (новых запросов к цели не делает).
	if cfg.CVE.Enabled && ctx.Err() == nil {
		cstart := time.Now()
		pre := rep
		pre.Findings = all
		cr := cve.Analyze(ctx, pre, cfg.CVE)
		cres := model.CheckResult{Module: cve.Module, Status: model.CheckOK, Findings: cr.Findings,
			Services: []model.ServiceInfo{}, DurationMs: time.Since(cstart).Milliseconds()}
		if cres.Findings == nil {
			cres.Findings = []model.Finding{}
		}
		if cr.Partial {
			cres.Status = model.CheckPartial
		}
		cres.Limitation = strings.Join(cr.Limitations, "; ")
		rep.ChecksExecuted = append(rep.ChecksExecuted, cve.Module)
		rep.CheckResults = append(rep.CheckResults, cres)
		all = append(all, cr.Findings...)
		for _, l := range cr.Limitations {
			rep.Limitations = append(rep.Limitations, cve.Module+": "+l)
		}
		if cr.Partial {
			problems++
		}
		cfg.logf("[модуль] %s: %s -> %s (находок: %d, %d мс)", target.NormalizedURL, cve.Module, cres.Status, len(cr.Findings), cres.DurationMs)
		cfg.emit(ProgressEvent{Kind: ProgressModuleDone, Target: target.NormalizedURL, Slug: slug, Module: cve.Module, Status: cres.Status,
			Findings: len(cr.Findings), DurationMs: cres.DurationMs})
	}
	rep.Findings = DedupSort(all)
	for _, f := range rep.Findings {
		rep.SummaryCounts[f.Severity]++
	}
	switch {
	case okish == 0:
		rep.Status = model.TargetFailed
	case problems > 0:
		rep.Status = model.TargetPartial
	default:
		rep.Status = model.TargetOK
	}
	fin := time.Now()
	rep.FinishedAt = fin.UTC()
	rep.DurationMs = fin.Sub(started).Milliseconds()
	cfg.logf("[готово] %s: %s, находок: %d, %d мс", target.NormalizedURL, rep.Status, len(rep.Findings), rep.DurationMs)
	cfg.emit(ProgressEvent{Kind: ProgressTargetDone, Target: target.NormalizedURL, Slug: slug, Status: rep.Status,
		Findings: len(rep.Findings), Services: len(rep.Services), DurationMs: rep.DurationMs})
	return rep
}

// moduleGrace — сколько ждать возврата частичного результата после истечения таймаута модуля.
const moduleGrace = 1 * time.Second

// runModule запускает модуль с таймаутом и recover; гарантированно возвращается по таймауту,
// даже если модуль игнорирует контекст.
func runModule(ctx context.Context, m checks.Check, target model.Target, ccfg checks.Config, timeout time.Duration) model.CheckResult {
	mctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	done := make(chan model.CheckResult, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				done <- model.CheckResult{Module: m.Name(), Status: model.CheckError,
					Error: fmt.Sprintf("паника в модуле: %v", p)}
			}
		}()
		done <- m.Run(mctx, target, ccfg)
	}()
	var res model.CheckResult
	select {
	case res = <-done:
	case <-mctx.Done():
		// Даём модулю короткое окно, чтобы вернуть уже собранный частичный результат.
		grace := time.NewTimer(moduleGrace)
		select {
		case res = <-done:
			grace.Stop()
		case <-grace.C:
			reason := "превышен таймаут модуля"
			if ctx.Err() != nil {
				reason = "выполнение отменено"
			}
			res = model.CheckResult{Module: m.Name(), Status: model.CheckError, Error: reason}
		}
	}
	if res.Module == "" {
		res.Module = m.Name()
	}
	if res.Findings == nil {
		res.Findings = []model.Finding{}
	}
	if res.Services == nil {
		res.Services = []model.ServiceInfo{}
	}
	if res.DurationMs == 0 {
		res.DurationMs = time.Since(start).Milliseconds()
	}
	return res
}

// DedupSort объединяет дубли по (TargetURL, Component, Title) и сортирует по критичности.
// При объединении свидетельства и модули сохраняются, берутся более строгие Status и Severity,
// непустые CVE/CVSS не теряются.
func DedupSort(in []model.Finding) []model.Finding {
	// Ключ включает порт и нормализованный список CVE: находки на разных портах и с разными CVE не сливаются.
	type key struct {
		t, c, title string
		port        int
		cve         string
	}
	idx := map[key]int{}
	out := make([]model.Finding, 0, len(in))
	for _, f := range in {
		k := key{f.TargetURL, f.Component, f.Title, f.Port, model.CVEKey(f.CVE)}
		if i, ok := idx[k]; ok {
			out[i] = mergeFindings(out[i], f)
			continue
		}
		idx[k] = len(out)
		out = append(out, f)
	}
	SortFindings(out)
	return out
}

func statusRank(s model.FindingStatus) int {
	switch s {
	case model.StatusConfirmed:
		return 3
	case model.StatusPotential:
		return 2
	case model.StatusInfo:
		return 1
	}
	return 0
}

// joinUnique присоединяет элементы b к a (оба — списки через sep); сравнение элементов точное
// (по trimmed), порядок сохраняется. Подстроки не считаются дублями:
// "Server: nginx" после "Server: nginx/1.18.0" и "http" после "http_baseline" сохраняются.
func joinUnique(a, b, sep string) string {
	if strings.TrimSpace(b) == "" {
		return a
	}
	if strings.TrimSpace(a) == "" {
		return b
	}
	seen := map[string]bool{}
	for _, p := range strings.Split(a, sep) {
		seen[strings.TrimSpace(p)] = true
	}
	out := a
	for _, p := range strings.Split(b, sep) {
		t := strings.TrimSpace(p)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out += sep + p
	}
	return out
}

// mergeFindings сливает две находки об одной проблеме на одном объекте.
func mergeFindings(a, b model.Finding) model.Finding {
	base, other := a, b
	if b.Severity.Weight() > a.Severity.Weight() {
		base, other = b, a
	}
	m := base
	m.Evidence = joinUnique(a.Evidence, b.Evidence, "\n---\n")
	m.Module = joinUnique(a.Module, b.Module, ", ")
	if statusRank(other.Status) > statusRank(m.Status) {
		m.Status = other.Status
	}
	if m.Severity.Weight() < other.Severity.Weight() {
		m.Severity = other.Severity
	}
	seen := map[string]bool{}
	var cves []string
	for _, c := range append(append([]string{}, a.CVE...), b.CVE...) {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c != "" && !seen[c] {
			seen[c] = true
			cves = append(cves, c)
		}
	}
	m.CVE = cves
	if m.CVSSv31 == nil || (other.CVSSv31 != nil && *other.CVSSv31 > *m.CVSSv31) {
		if other.CVSSv31 != nil {
			m.CVSSv31 = other.CVSSv31
			m.CVSSSource = other.CVSSSource
			m.CVSSVector = other.CVSSVector
		}
	}
	if m.CVSSSource == "" {
		m.CVSSSource = other.CVSSSource
	}
	if m.CVSSVector == "" && m.CVSSv31 != nil && other.CVSSv31 != nil && *m.CVSSv31 == *other.CVSSv31 {
		m.CVSSVector = other.CVSSVector
	}
	if m.Category == "" {
		m.Category = other.Category
	}
	if m.Version == "" {
		m.Version = other.Version
	} else if other.Version != "" && other.Version != m.Version {
		// разные версии не теряем
		m.Evidence = joinUnique(m.Evidence, "Дополнительная версия: "+other.Version, "\n---\n")
	}
	return m
}

// SortFindings: критичность (убыв.), подтверждённые выше потенциальных, затем по названию.
func SortFindings(fs []model.Finding) {
	rank := func(s model.FindingStatus) int {
		switch s {
		case model.StatusConfirmed:
			return 0
		case model.StatusPotential:
			return 1
		case model.StatusInfo:
			return 2
		}
		return 3
	}
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity.Weight() != b.Severity.Weight() {
			return a.Severity.Weight() > b.Severity.Weight()
		}
		if rank(a.Status) != rank(b.Status) {
			return rank(a.Status) < rank(b.Status)
		}
		if a.TargetURL != b.TargetURL {
			return a.TargetURL < b.TargetURL
		}
		if a.Component != b.Component {
			return a.Component < b.Component
		}
		return a.Title < b.Title
	})
}

const topPrioritiesLimit = 20

// RunBatch прогоняет все цели (не более cfg.Concurrency одновременно) и строит сводный отчёт.
// Порядок отчётов соответствует порядку целей.
func RunBatch(ctx context.Context, targets []model.Target, sourceFile string, cfg Config) ([]model.TargetReport, model.SummaryReport) {
	cfg = cfg.withDefaults()
	reports := make([]model.TargetReport, len(targets))
	// Один лимитер на хост: несколько целей на одном хосте/прокси не умножают RPS.
	limiters := map[string]*ratelimit.Limiter{}
	for _, t := range targets {
		h := strings.ToLower(t.Host)
		if limiters[h] == nil {
			limiters[h] = ratelimit.New(cfg.RPS)
		}
	}
	sem := make(chan struct{}, cfg.Concurrency)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, t model.Target) {
			defer wg.Done()
			defer func() { <-sem }()
			reports[i] = runTarget(ctx, t, cfg, limiters[strings.ToLower(t.Host)])
			if cfg.OnReport != nil {
				cfg.OnReport(reports[i])
			}
		}(i, t)
	}
	wg.Wait()
	return reports, BuildSummary(reports, sourceFile, cfg.PortFilter)
}

// BuildSummary агрегирует отчёты по целям в сводный.
func BuildSummary(reports []model.TargetReport, sourceFile string, pf model.PortFilter) model.SummaryReport {
	if pf.Mode == "" {
		pf.Mode = model.PortModeURLOnly
	}
	for _, r := range reports {
		for _, p := range r.Target.AllowedPorts {
			if p != r.Target.TargetPort {
				pf.CSVPorts = true
			}
		}
	}
	s := model.SummaryReport{
		GeneratedAt:             time.Now().UTC(),
		SourceFile:              sourceFile,
		PortFilter:              pf,
		TotalTargets:            len(reports),
		TotalFindingsBySeverity: map[model.Severity]int{},
		Targets:                 []model.TargetSummaryRow{},
		TopPriorities:           []model.Finding{},
		Limitations: []string{
			"Сканер выполняет только безопасные проверки (без эксплуатации, подбора паролей и нагрузки); отсутствие находки не доказывает отсутствие уязвимости.",
			"CVSS v3.1 присваивается только находкам с CVE; для конфигурационных нарушений указана критичность с обоснованием.",
			"Статус «потенциальная уязвимость» означает, что требуется ручная верификация.",
		},
	}
	var prio []model.Finding
	for _, r := range reports {
		row := model.TargetSummaryRow{
			URL: r.Target.NormalizedURL, Host: r.Target.Host, Port: r.Target.TargetPort,
			Status: r.Status, ReportSlug: r.Target.Slug(),
			FindingsBySev: map[model.Severity]int{}, TotalFindings: len(r.Findings),
			Services: r.Services, DurationMs: r.DurationMs, Limitations: r.Limitations,
		}
		for k, v := range r.SummaryCounts {
			row.FindingsBySev[k] = v
			s.TotalFindingsBySeverity[k] += v
		}
		if r.Status == model.TargetFailed {
			s.FailedTargets++
			if len(r.Limitations) > 0 {
				row.Error = r.Limitations[0]
			}
			s.Limitations = append(s.Limitations, fmt.Sprintf("%s: цель не просканирована (%s)", r.Target.NormalizedURL, row.Error))
		} else {
			s.SucceededTargets++
			if r.Status == model.TargetPartial {
				s.Limitations = append(s.Limitations, fmt.Sprintf("%s: проверка выполнена не полностью (%d ограничений, см. отчёт цели)", r.Target.NormalizedURL, len(r.Limitations)))
			}
		}
		s.Targets = append(s.Targets, row)
		for _, f := range r.Findings {
			if f.Severity != model.SeverityInfo && (f.Status == model.StatusConfirmed || f.Status == model.StatusPotential) {
				prio = append(prio, f)
			}
		}
	}
	SortFindings(prio)
	if len(prio) > topPrioritiesLimit {
		prio = prio[:topPrioritiesLimit]
	}
	if prio != nil {
		s.TopPriorities = prio
	}
	return s
}

func svcUnknown(v string) bool { return v == "" || v == "unknown" }

// mergeService объединяет сведения о службе на одном порту от разных модулей:
// берёт определённую службу/версию, если у другой записи они неизвестны, и сохраняет оба основания.
func mergeService(a, b model.ServiceInfo) model.ServiceInfo {
	if (a.Service == "" || a.Service == "unknown" || a.Service == "tls") && b.Service != "" && b.Service != "unknown" {
		a.Service = b.Service
	}
	if svcUnknown(a.Version) && !svcUnknown(b.Version) {
		a.Version = b.Version
	}
	if b.Basis != "" && !strings.Contains(a.Basis, b.Basis) {
		if a.Basis == "" {
			a.Basis = b.Basis
		} else {
			a.Basis += "; " + b.Basis
		}
	}
	if a.State == "" {
		a.State = b.State
	}
	return a
}
