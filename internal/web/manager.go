package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"rusal-web-audit/internal/checks"
	"rusal-web-audit/internal/cve"
	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/orchestrator"
	"rusal-web-audit/internal/report"
	"rusal-web-audit/internal/scope"
	"rusal-web-audit/internal/targets"
)

// Статусы запуска.
const (
	StatusQueued      = "queued"
	StatusRunning     = "running"
	StatusDone        = "done"    // все цели просканированы полностью (ok)
	StatusPartial     = "partial" // запуск завершён, но часть целей partial/failed (результаты неполные)
	StatusCanceled    = "canceled"
	StatusFailed      = "failed"
	StatusInterrupted = "interrupted" // сервер остановился во время выполнения (обнаружено при загрузке истории)
)

// Ограничения входных данных Web UI.
const (
	MaxTargets          = 500
	MinModuleTimeoutSec = 1
	MaxModuleTimeoutSec = 600
	MinUIRPS            = 0.25 // нижняя граница ползунка UI (сервер отвергает только rps<=0 и rps>2)
	maxEvents           = 500
	runFile             = "run.json"
)

var (
	runIDRe  = regexp.MustCompile("^[a-zA-Z0-9_-]+$")
	fileRe   = regexp.MustCompile("^([A-Za-z0-9_.-]+)\\.(html|json|md)$")
	slugRe   = regexp.MustCompile("^[a-z0-9][a-z0-9._-]*$")
	errBusy  = errors.New("уже выполняется другой запуск: дождитесь завершения или отмените его")
	errNoRun = errors.New("запуск не найден")
	errName  = errors.New("недопустимый идентификатор или имя файла")
)

// ValidationError — ошибка входных данных запуска (HTTP 400).
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func verr(format string, a ...any) error { return &ValidationError{Msg: fmt.Sprintf(format, a...)} }

// ManagerOptions — параметры RunManager, заданные при старте сервера (CLI). Браузер их менять не может.
type ManagerOptions struct {
	OutDir         string           // каталог -out; история и отчёты — в OutDir/runs/<run_id>/
	Registry       *checks.Registry // доступные модули (nil — checks.DefaultRegistry())
	DefaultChecks  []string         // модули, отмеченные в UI по умолчанию (пусто — все)
	RootCAs        *x509.CertPool   // из -ca-file (только флаг CLI)
	CAFile         string           // путь -ca-file (в UI показывается только имя файла)
	RequestTimeout time.Duration    // таймаут запроса (-timeout)
	Concurrency    int              // целей одновременно
	CVE            cve.Options      // базовые параметры CVE (кэш, адреса API для тестов); Enabled/Online задаются запуском
	SelfAddr       string           // адрес самого UI — его нельзя сканировать
	Logf           func(format string, a ...any)
}

// RunRequest — параметры запуска из браузера (после разбора JSON/multipart).
type RunRequest struct {
	URLs             string   // текстовое поле (по одному URL в строке или CSV)
	URLsFormat       string   // "txt" (по умолчанию) | "csv"
	FileName         string   // имя загруженного файла (.txt/.csv) — только для выбора формата
	FileData         []byte   // содержимое загруженного файла
	RPS              *float64 // nil — 2.0
	Ports            string   // как -ports
	ModuleTimeoutSec int      // 0 — 3×таймаут запроса
	Checks           []string // как -checks; пусто — все доступные
	CVE              *bool    // nil — включено
	CVEOnline        bool
	RetryOf          string // id прошлого запуска: если URLs/FileData не заданы, берутся сохранённые входные данные того запуска
}

// RunParams — сохранённые параметры запуска.
type RunParams struct {
	RPS              float64  `json:"rps"`
	Ports            string   `json:"ports"`
	ModuleTimeoutSec int      `json:"module_timeout_sec"`
	Checks           []string `json:"checks"`
	CVE              bool     `json:"cve"`
	CVEOnline        bool     `json:"cve_online"`
	CAFile           string   `json:"ca_file,omitempty"` // только имя файла
	Source           string   `json:"source"`
	HasInput         bool     `json:"has_input,omitempty"` // входные данные сохранены: «Повторить запуск» воспроизводит их точно (в т.ч. CSV)
	RetryOf          string   `json:"retry_of,omitempty"`  // запуск, с которого повторены входные данные
}

// TargetProgress — ход сканирования одной цели.
type TargetProgress struct {
	URL        string            `json:"url"`
	Slug       string            `json:"slug"`
	Status     string            `json:"status"`  // pending | running | ok | partial | failed
	Modules    map[string]string `json:"modules"` // модуль → running | ok | partial | failed | skipped
	Findings   int               `json:"findings"`
	Services   int               `json:"services"`
	DurationMs int64             `json:"duration_ms"`
}

// Event — запись журнала событий запуска.
type Event struct {
	At   time.Time `json:"at"`
	Text string    `json:"text"`
}

// Run — метаданные запуска (сохраняются в runs/<id>/run.json).
type Run struct {
	ID              string                 `json:"id"`
	Status          string                 `json:"status"`
	CreatedAt       time.Time              `json:"created_at"`
	StartedAt       time.Time              `json:"started_at"`
	FinishedAt      time.Time              `json:"finished_at"`
	Params          RunParams              `json:"params"`
	Total           int                    `json:"total"`
	Done            int                    `json:"done"`
	Targets         []TargetProgress       `json:"targets"`
	Events          []Event                `json:"events"`
	EventsDropped   int                    `json:"events_dropped,omitempty"`
	Counts          map[model.Severity]int `json:"counts"`
	LoadErrors      []string               `json:"load_errors,omitempty"`
	CancelRequested bool                   `json:"cancel_requested,omitempty"`
	Error           string                 `json:"error,omitempty"`

	slugIdx map[string]int
}

// RunManager управляет запусками: не более одного активного, история в OutDir/runs.
type RunManager struct {
	opts ManagerOptions
	base string

	mu       sync.Mutex
	runs     map[string]*Run
	activeID string
	stopping bool // Shutdown вызван: активный запуск остановлен сигналом, а не пользователем
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// NewRunManager создаёт менеджер и загружает историю запусков из OutDir/runs.
func NewRunManager(o ManagerOptions) (*RunManager, error) {
	if o.OutDir == "" {
		o.OutDir = "./reports"
	}
	if o.Registry == nil {
		o.Registry = checks.DefaultRegistry()
	}
	if o.RequestTimeout <= 0 {
		o.RequestTimeout = 10 * time.Second
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 3
	}
	base, err := filepath.Abs(filepath.Join(o.OutDir, "runs"))
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(base, 0o755); err != nil {
		return nil, fmt.Errorf("каталог истории запусков: %w", err)
	}
	m := &RunManager{opts: o, base: base, runs: map[string]*Run{}}
	m.loadHistory()
	return m, nil
}

func (m *RunManager) logf(format string, a ...any) {
	if m.opts.Logf != nil {
		m.opts.Logf(format, a...)
	}
}

func (m *RunManager) loadHistory() {
	ents, err := os.ReadDir(m.base)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() || !runIDRe.MatchString(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(m.base, e.Name(), runFile))
		if err != nil {
			continue
		}
		var r Run
		if json.Unmarshal(b, &r) != nil || r.ID != e.Name() {
			continue
		}
		if r.Status == StatusQueued || r.Status == StatusRunning {
			r.Status = StatusInterrupted
			r.Error = "сервер был остановлен во время выполнения запуска; отчёты могут отсутствовать"
			m.save(&r)
		}
		m.runs[r.ID] = &r
	}
}

// save атомарно записывает run.json (вызывается под m.mu или до публикации запуска).
// Возвращает ошибку (и логирует её): вызывающий решает, критична ли она для статуса запуска.
func (m *RunManager) save(r *Run) error {
	dir := filepath.Join(m.base, r.ID)
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		m.logf("[web] не удалось сериализовать %s: %v", r.ID, err)
		return err
	}
	tmp := filepath.Join(dir, runFile+".tmp")
	fail := func(what string, err error) error {
		_ = os.Remove(tmp)
		m.logf("[web] не удалось сохранить %s (%s): %v", r.ID, what, err)
		return fmt.Errorf("%s: %w", what, err)
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return fail("создание временного файла", err)
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return fail("запись", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fail("fsync", err)
	}
	if err := f.Close(); err != nil {
		return fail("закрытие", err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, runFile)); err != nil {
		return fail("переименование", err)
	}
	return nil
}

func (r *Run) addEvent(text string) {
	r.Events = append(r.Events, Event{At: time.Now().UTC(), Text: text})
	if n := len(r.Events) - maxEvents; n > 0 {
		r.Events = append([]Event(nil), r.Events[n:]...)
		r.EventsDropped += n
	}
}

func newRunID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b[:])
}

// ConfigInfo — параметры, отображаемые в UI.
type ConfigInfo struct {
	MinRPS              float64  `json:"min_rps"`
	MaxRPS              float64  `json:"max_rps"`
	DefaultRPS          float64  `json:"default_rps"`
	Checks              []string `json:"checks"`
	DefaultChecks       []string `json:"default_checks"`
	CAFile              string   `json:"ca_file"`
	ModuleTimeoutSec    int      `json:"module_timeout_sec"`
	MaxModuleTimeoutSec int      `json:"max_module_timeout_sec"`
	MaxTargets          int      `json:"max_targets"`
	CVEModule           string   `json:"cve_module"`
}

// Config возвращает сведения для UI (путь -ca-file — только имя файла).
func (m *RunManager) Config() ConfigInfo {
	def := m.opts.DefaultChecks
	if len(def) == 0 {
		def = m.opts.Registry.Names()
	}
	ca := ""
	if m.opts.CAFile != "" {
		ca = filepath.Base(m.opts.CAFile)
	}
	return ConfigInfo{MinRPS: MinUIRPS, MaxRPS: orchestrator.MaxRPS, DefaultRPS: orchestrator.DefaultRPS,
		Checks: m.opts.Registry.Names(), DefaultChecks: def, CAFile: ca,
		ModuleTimeoutSec: int((3 * m.opts.RequestTimeout).Seconds()), MaxModuleTimeoutSec: MaxModuleTimeoutSec,
		MaxTargets: MaxTargets, CVEModule: cve.Module}
}

// guardTarget — SSRF-защита Web UI: запрещены link-local (в т.ч. 169.254.169.254 — метаданные облаков),
// unspecified/multicast-адреса, имена сервисов метаданных и сам адрес Web UI. Схемы — только http/https,
// учётные данные в URL запрещены (проверяет scope.ParseTarget). Область сканирования не расширяется:
// используются только AllowedPorts цели.
func (m *RunManager) guardTarget(t model.Target) error {
	h := strings.Trim(strings.ToLower(t.Host), "[]")
	switch h {
	case "metadata", "metadata.google.internal", "instance-data", "instance-data.ec2.internal":
		return fmt.Errorf("хост %q запрещён (SSRF-защита: сервис метаданных облака)", h)
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
			return fmt.Errorf("адрес %s запрещён (SSRF-защита: link-local/метаданные облака/unspecified/multicast)", ip)
		}
	}
	if m.opts.SelfAddr != "" {
		sh, sp, err := net.SplitHostPort(m.opts.SelfAddr)
		if err == nil {
			self := isLoopbackHost(h) || h == strings.Trim(strings.ToLower(sh), "[]")
			if ip := net.ParseIP(sh); ip != nil && ip.IsUnspecified() {
				self = self || isLoopbackHost(h)
			}
			if self {
				for _, p := range t.AllowedPorts {
					if fmt.Sprint(p) == sp {
						return fmt.Errorf("сканирование самого Web UI (%s) запрещено", m.opts.SelfAddr)
					}
				}
			}
		}
	}
	return nil
}

// Сохранённые входные данные запуска (для воспроизводимого «Повторить запуск», в т.ч. CSV с персональными портами).
// Эти файлы не отдаются через /api/runs/{id}/files (имена не подходят под whitelist отчётов).
const (
	inputMetaFile = "input_meta.json"
	inputURLsFile = "input_urls.txt"
	inputDataFile = "input_file.bin"
)

type inputMeta struct {
	URLsFormat string `json:"urls_format"`
	FileName   string `json:"file_name"`
	HasURLs    bool   `json:"has_urls"`
	HasFile    bool   `json:"has_file"`
}

func (m *RunManager) saveInput(dir string, req RunRequest) error {
	meta := inputMeta{URLsFormat: req.URLsFormat, FileName: req.FileName, HasURLs: strings.TrimSpace(req.URLs) != "", HasFile: req.FileData != nil}
	if meta.HasURLs {
		if err := os.WriteFile(filepath.Join(dir, inputURLsFile), []byte(req.URLs), 0o600); err != nil {
			return err
		}
	}
	if meta.HasFile {
		if err := os.WriteFile(filepath.Join(dir, inputDataFile), req.FileData, 0o600); err != nil {
			return err
		}
	}
	b, _ := json.Marshal(meta)
	return os.WriteFile(filepath.Join(dir, inputMetaFile), b, 0o600)
}

// loadInput подставляет в req сохранённые входные данные запуска RetryOf (только если req не содержит собственных целей).
func (m *RunManager) loadInput(req *RunRequest) error {
	if req.RetryOf == "" || strings.TrimSpace(req.URLs) != "" || req.FileData != nil {
		return nil
	}
	if !runIDRe.MatchString(req.RetryOf) {
		return verr("retry_of: недопустимый идентификатор запуска")
	}
	m.mu.Lock()
	_, known := m.runs[req.RetryOf]
	m.mu.Unlock()
	if !known {
		return verr("retry_of: запуск не найден")
	}
	dir := filepath.Join(m.base, req.RetryOf)
	mb, err := os.ReadFile(filepath.Join(dir, inputMetaFile))
	var meta inputMeta
	if err != nil || json.Unmarshal(mb, &meta) != nil {
		return verr("у запуска %s нет сохранённых входных данных (он создан до обновления): введите цели или загрузите файл заново", req.RetryOf)
	}
	if meta.HasURLs {
		b, err := os.ReadFile(filepath.Join(dir, inputURLsFile))
		if err != nil {
			return verr("сохранённые входные данные запуска %s повреждены: %v", req.RetryOf, err)
		}
		req.URLs, req.URLsFormat = string(b), meta.URLsFormat
	}
	if meta.HasFile {
		b, err := os.ReadFile(filepath.Join(dir, inputDataFile))
		if err != nil {
			return verr("сохранённые входные данные запуска %s повреждены: %v", req.RetryOf, err)
		}
		req.FileData, req.FileName = b, meta.FileName
	}
	return nil
}

func (m *RunManager) buildTargets(req RunRequest, pf model.PortFilter) ([]model.Target, []targets.LoadError, string, error) {
	var all []model.Target
	var lerrs []targets.LoadError
	var sources []string
	seen := map[string]bool{}
	addList := func(ts []model.Target, le []targets.LoadError) {
		lerrs = append(lerrs, le...)
		for _, t := range ts {
			if seen[t.NormalizedURL] {
				continue
			}
			if err := m.guardTarget(t); err != nil {
				lerrs = append(lerrs, targets.LoadError{Value: t.RawURL, Err: err.Error()})
				continue
			}
			seen[t.NormalizedURL] = true
			all = append(all, t)
		}
	}
	if strings.TrimSpace(req.URLs) != "" {
		name := "input.txt"
		switch strings.ToLower(req.URLsFormat) {
		case "", "txt":
		case "csv":
			name = "input.csv"
		default:
			return nil, nil, "", verr("format: допустимы txt или csv")
		}
		ts, le, err := targets.LoadFromReader(strings.NewReader(req.URLs), name, pf)
		if err != nil {
			return nil, nil, "", verr("список URL: %v", err)
		}
		addList(ts, le)
		sources = append(sources, "поле ввода")
	}
	if req.FileData != nil {
		base := filepath.Base(strings.ReplaceAll(req.FileName, "\\", "/"))
		ext := strings.ToLower(filepath.Ext(base))
		if ext != ".txt" && ext != ".csv" {
			return nil, nil, "", verr("файл целей должен быть .txt или .csv")
		}
		ts, le, err := targets.LoadFromReader(bytes.NewReader(req.FileData), "upload"+ext, pf)
		if err != nil {
			return nil, nil, "", verr("файл %s: %v", base, err)
		}
		addList(ts, le)
		sources = append(sources, "файл "+base)
	}
	if len(sources) == 0 {
		return nil, nil, "", verr("не заданы цели: введите URL или загрузите .txt/.csv")
	}
	if len(all) == 0 {
		msg := "нет ни одного корректного URL"
		if len(lerrs) > 0 {
			var ex []string
			for i, le := range lerrs {
				if i == 3 {
					break
				}
				ex = append(ex, le.String())
			}
			msg += ": " + strings.Join(ex, "; ")
		}
		return nil, nil, "", verr("%s", msg)
	}
	if len(all) > MaxTargets {
		return nil, nil, "", verr("слишком много целей: %d (максимум %d)", len(all), MaxTargets)
	}
	return all, lerrs, strings.Join(sources, " + "), nil
}

// Start проверяет параметры и запускает сканирование в фоне. Ошибки: *ValidationError (400), занят (409).
func (m *RunManager) Start(req RunRequest) (*Run, error) {
	rps := orchestrator.DefaultRPS
	if req.RPS != nil {
		rps = *req.RPS
	}
	if err := orchestrator.ValidateRPS(rps); err != nil {
		return nil, verr("%v", err)
	}
	rps = orchestrator.EffectiveRPS(rps)
	pf, err := scope.ParsePortFilter(req.Ports)
	if err != nil {
		return nil, verr("ports: %v", err)
	}
	modTimeout := 3 * m.opts.RequestTimeout
	if req.ModuleTimeoutSec != 0 {
		if req.ModuleTimeoutSec < MinModuleTimeoutSec || req.ModuleTimeoutSec > MaxModuleTimeoutSec {
			return nil, verr("module_timeout_sec должен быть от %d до %d", MinModuleTimeoutSec, MaxModuleTimeoutSec)
		}
		modTimeout = time.Duration(req.ModuleTimeoutSec) * time.Second
	}
	reqTimeout := m.opts.RequestTimeout
	if reqTimeout > modTimeout {
		reqTimeout = modTimeout
	}
	reg, err := m.opts.Registry.Subset(req.Checks)
	if err != nil {
		return nil, verr("checks: %v", err)
	}
	if len(reg.Names()) == 0 {
		return nil, verr("checks: не выбрано ни одного модуля")
	}
	cveOn := req.CVE == nil || *req.CVE
	if req.CVEOnline && !cveOn {
		return nil, verr("cve_online требует включённой стадии CVE")
	}
	if err := m.loadInput(&req); err != nil {
		return nil, err
	}
	tl, lerrs, source, err := m.buildTargets(req, pf)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activeID != "" {
		return nil, errBusy
	}
	id := newRunID()
	for m.runs[id] != nil {
		id = newRunID()
	}
	dir := filepath.Join(m.base, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("каталог запуска: %w", err)
	}
	ca := ""
	if m.opts.CAFile != "" {
		ca = filepath.Base(m.opts.CAFile)
	}
	r := &Run{ID: id, Status: StatusQueued, CreatedAt: time.Now().UTC(), Total: len(tl),
		Params: RunParams{RPS: rps, Ports: req.Ports, ModuleTimeoutSec: int(modTimeout / time.Second), Checks: reg.Names(),
			CVE: cveOn, CVEOnline: cveOn && req.CVEOnline, CAFile: ca, Source: source},
		Counts: map[model.Severity]int{}, slugIdx: map[string]int{}}
	for i, t := range tl {
		slug := t.Slug()
		r.Targets = append(r.Targets, TargetProgress{URL: t.NormalizedURL, Slug: slug, Status: "pending", Modules: map[string]string{}})
		r.slugIdx[slug] = i
	}
	for _, le := range lerrs {
		r.LoadErrors = append(r.LoadErrors, le.String())
	}
	if err := m.saveInput(dir, req); err != nil {
		m.logf("[web] %s: не удалось сохранить входные данные: %v", id, err)
		r.addEvent("внимание: входные данные запуска не сохранены (" + err.Error() + ") — «Повторить запуск» потребует загрузить файл заново")
	} else {
		r.Params.HasInput = true
	}
	r.Params.RetryOf = req.RetryOf
	if strings.TrimSpace(req.Ports) != "" && (strings.EqualFold(req.URLsFormat, "csv") || strings.HasSuffix(strings.ToLower(req.FileName), ".csv")) {
		r.addEvent("внимание: задан фильтр портов «" + req.Ports + "» — персональные порты CSV (http_port/https_port/extra_port) ограничены этим списком; оставьте поле «Порты» пустым, чтобы сканировать порты из файла")
	}
	r.addEvent(fmt.Sprintf("запуск создан: целей %d, пропущено строк %d, RPS %.2g, модули: %s", len(tl), len(lerrs), rps, strings.Join(reg.Names(), ", ")))
	m.save(r)
	m.runs[id] = r

	cveOpts := m.opts.CVE
	cveOpts.Enabled = cveOn
	cveOpts.Online = cveOn && req.CVEOnline
	cfg := orchestrator.Config{
		Registry: reg, RequestTimeout: reqTimeout, ModuleTimeout: modTimeout, RPS: rps,
		Concurrency: m.opts.Concurrency, PortFilter: pf, Logf: m.opts.Logf, CVE: cveOpts,
		RootCAs: m.opts.RootCAs, CAFile: m.opts.CAFile,
		Progress: func(e orchestrator.ProgressEvent) { m.onProgress(id, e) },
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.activeID, m.cancel = id, cancel
	m.wg.Add(1)
	go m.execute(ctx, cancel, id, dir, tl, lerrs, source, cfg)
	return r.clone(), nil
}

func uiModuleStatus(s string) string {
	switch s {
	case model.CheckError:
		return "failed"
	case "":
		return "running"
	}
	return s
}

func (m *RunManager) onProgress(id string, e orchestrator.ProgressEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runs[id]
	if r == nil {
		return
	}
	i, ok := r.slugIdx[e.Slug]
	if !ok {
		return
	}
	tp := &r.Targets[i]
	switch e.Kind {
	case orchestrator.ProgressTargetStart:
		tp.Status = "running"
		r.addEvent("старт цели " + e.Target)
	case orchestrator.ProgressModuleStart:
		tp.Modules[e.Module] = "running"
	case orchestrator.ProgressModuleDone:
		st := uiModuleStatus(e.Status)
		tp.Modules[e.Module] = st
		r.addEvent(fmt.Sprintf("%s: %s → %s (находок %d, %d мс)", e.Target, e.Module, st, e.Findings, e.DurationMs))
	case orchestrator.ProgressTargetDone:
		tp.Status, tp.Findings, tp.Services, tp.DurationMs = e.Status, e.Findings, e.Services, e.DurationMs
		r.Done++
		r.addEvent(fmt.Sprintf("цель завершена %s: %s, находок %d, %d мс", e.Target, e.Status, e.Findings, e.DurationMs))
		m.save(r)
	}
}

func (m *RunManager) execute(ctx context.Context, cancel context.CancelFunc, id, dir string, tl []model.Target, lerrs []targets.LoadError, source string, cfg orchestrator.Config) {
	defer m.wg.Done()
	defer cancel()
	m.mu.Lock()
	if r := m.runs[id]; r != nil {
		r.Status = StatusRunning
		r.StartedAt = time.Now().UTC()
		m.save(r)
	}
	m.mu.Unlock()

	// Инкрементальное сохранение: готовый отчёт цели сразу попадает на диск (при аварийном завершении он не теряется).
	cfg.OnReport = func(rep model.TargetReport) {
		if _, err := report.WriteTarget(dir, rep); err != nil {
			m.logf("[web] %s: не удалось сохранить отчёт цели %s: %v (будет повторная попытка при финальной записи)", id, rep.Target.NormalizedURL, err)
		}
	}
	reports, summary := orchestrator.RunBatch(ctx, tl, source, cfg)
	canceled := ctx.Err() != nil
	m.mu.Lock()
	stopped := m.stopping
	m.mu.Unlock()
	for _, le := range lerrs {
		summary.Limitations = append(summary.Limitations, "строка пропущена при загрузке: "+le.String())
	}
	if canceled {
		summary.Limitations = append(summary.Limitations, "запуск отменён пользователем — результаты частичные")
	}
	if stopped {
		summary.Limitations = append(summary.Limitations, "сервер остановлен сигналом во время запуска — результаты частичные")
	}
	// Ошибка записи одного отчёта не прерывает запись остальных отчётов и сводки (WriteBatch собирает все ошибки).
	werrs := report.WriteBatch(dir, reports, &summary, true, m.logf)
	var werr error
	if len(werrs) > 0 {
		werr = errors.Join(werrs...)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runs[id]
	if r != nil {
		for _, rep := range reports {
			if i, ok := r.slugIdx[rep.Target.Slug()]; ok {
				tp := &r.Targets[i]
				tp.Status, tp.Findings, tp.Services, tp.DurationMs = rep.Status, len(rep.Findings), len(rep.Services), rep.DurationMs
				for _, cr := range rep.CheckResults {
					tp.Modules[cr.Module] = uiModuleStatus(cr.Status)
				}
			}
		}
		r.Done = len(reports)
		for k, v := range summary.TotalFindingsBySeverity {
			r.Counts[k] = v
		}
		r.FinishedAt = time.Now().UTC()
		switch {
		case werr != nil:
			r.Status = StatusFailed
			r.Error = "ошибка записи отчётов: " + werr.Error()
		case stopped:
			r.Status = StatusInterrupted
			r.Error = "сервер остановлен сигналом во время выполнения; частичные отчёты сохранены"
		case canceled:
			r.Status = StatusCanceled
		default:
			r.Status = outcomeStatus(reports)
			if r.Status == StatusPartial {
				r.Error = "часть целей просканирована не полностью (partial/failed) — см. отчёты целей и ограничения"
			} else if r.Status == StatusFailed {
				r.Error = "ни одна цель не была просканирована"
			}
		}
		r.addEvent(fmt.Sprintf("запуск завершён: %s (целей %d, успешно %d, не удалось %d)", r.Status, summary.TotalTargets, summary.SucceededTargets, summary.FailedTargets))
		if err := m.save(r); err != nil {
			r.Error = strings.TrimSpace(r.Error + " [run.json не сохранён: " + err.Error() + " — статус после перезапуска может отображаться некорректно]")
			r.addEvent("ошибка сохранения run.json: " + err.Error())
		}
	}
	m.activeID, m.cancel = "", nil
}

// outcomeStatus — итоговый статус завершённого (не отменённого) запуска: done — все цели ok; failed — ни одна цель не
// просканирована (или целей нет); partial — часть целей partial/failed.
func outcomeStatus(reports []model.TargetReport) string {
	if len(reports) == 0 {
		return StatusFailed
	}
	failed, notOK := 0, 0
	for _, r := range reports {
		if r.Status == model.TargetFailed {
			failed++
		}
		if r.Status != model.TargetOK {
			notOK++
		}
	}
	switch {
	case failed == len(reports):
		return StatusFailed
	case notOK > 0:
		return StatusPartial
	}
	return StatusDone
}

// Cancel отменяет активный запуск (вызывает CancelFunc контекста RunBatch).
func (m *RunManager) Cancel(id string) error {
	if !runIDRe.MatchString(id) {
		return errName
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runs[id]
	if r == nil {
		return errNoRun
	}
	if m.activeID != id || m.cancel == nil {
		return errNotActive
	}
	r.CancelRequested = true
	r.addEvent("запрошена отмена запуска")
	m.cancel()
	return nil
}

var errNotActive = errors.New("запуск не выполняется")

// Wait ждёт завершения активного запуска (тесты, остановка сервера).
func (m *RunManager) Wait() { m.wg.Wait() }

// Shutdown отменяет активный запуск и ждёт записи частичных отчётов (не дольше ctx).
func (m *RunManager) Shutdown(ctx context.Context) {
	m.mu.Lock()
	m.stopping = true
	if m.cancel != nil {
		m.cancel()
	}
	m.mu.Unlock()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (r *Run) clone() *Run {
	b, _ := json.Marshal(r)
	var c Run
	_ = json.Unmarshal(b, &c)
	return &c
}

// Get возвращает копию метаданных запуска.
func (m *RunManager) Get(id string) (*Run, bool) {
	if !runIDRe.MatchString(id) {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runs[id]
	if r == nil {
		return nil, false
	}
	return r.clone(), true
}

// RunListItem — строка истории запусков.
type RunListItem struct {
	ID         string                 `json:"id"`
	Status     string                 `json:"status"`
	CreatedAt  time.Time              `json:"created_at"`
	FinishedAt time.Time              `json:"finished_at"`
	Total      int                    `json:"total"`
	Done       int                    `json:"done"`
	Counts     map[model.Severity]int `json:"counts"`
	Source     string                 `json:"source"`
	Active     bool                   `json:"active"`
}

// List — история запусков (новые сверху).
func (m *RunManager) List() []RunListItem {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]RunListItem, 0, len(m.runs))
	for _, r := range m.runs {
		counts := map[model.Severity]int{}
		for k, v := range r.Counts {
			counts[k] = v
		}
		out = append(out, RunListItem{ID: r.ID, Status: r.Status, CreatedAt: r.CreatedAt, FinishedAt: r.FinishedAt,
			Total: r.Total, Done: r.Done, Counts: counts, Source: r.Params.Source, Active: r.ID == m.activeID})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out
}

// ActiveID — идентификатор активного запуска ("" — нет).
func (m *RunManager) ActiveID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeID
}

// Summary возвращает summary.json запуска (nil — ещё нет).
func (m *RunManager) Summary(id string) json.RawMessage {
	p, err := m.FilePath(id, "summary.json")
	if err != nil {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil || !json.Valid(b) {
		return nil
	}
	return b
}

// FilePath возвращает путь к файлу отчёта с защитой от path traversal:
// run_id — ^[a-zA-Z0-9_-]+$; имя — summary или slug цели ЭТОГО запуска; расширение — .html/.json/.md;
// итоговый путь после filepath.Clean обязан лежать внутри каталога запуска.
func (m *RunManager) FilePath(id, name string) (string, error) {
	if !runIDRe.MatchString(id) {
		return "", errName
	}
	mm := fileRe.FindStringSubmatch(name)
	if mm == nil || strings.Contains(name, "..") {
		return "", errName
	}
	stem := mm[1]
	m.mu.Lock()
	r := m.runs[id]
	allowed := stem == "summary"
	if r != nil && !allowed && slugRe.MatchString(stem) {
		for _, t := range r.Targets {
			if t.Slug == stem {
				allowed = true
				break
			}
		}
	}
	m.mu.Unlock()
	if r == nil {
		return "", errNoRun
	}
	if !allowed {
		return "", errName
	}
	dir := filepath.Join(m.base, id)
	p := filepath.Clean(filepath.Join(dir, name))
	rel, err := filepath.Rel(dir, p)
	if err != nil || rel != name || strings.HasPrefix(rel, "..") || strings.ContainsAny(rel, "/\\") {
		return "", errName
	}
	if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
		return "", errNoRun
	}
	return p, nil
}
