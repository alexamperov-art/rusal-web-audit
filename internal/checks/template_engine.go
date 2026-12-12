package checks

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/scope"
)

// Пассивный движок шаблонов в стиле Nuclei (template_audit): декларативные JSON-шаблоны, только GET/HEAD,
// пути строго внутри префикса цели, общий лимитер хоста, один HTTP-запрос на уникальный путь,
// калибровка soft-404 (SPA-fallback) и извлечение (product, version) в Components для стадии cve_lookup.

//go:embed templates/*.json
var builtinTemplatesFS embed.FS

const (
	templateAuditName     = "template_audit"
	templateMaxBody       = 256 * 1024
	maxTemplatePaths      = 8  // путей в одном шаблоне
	maxTemplateUniquePath = 40 // уникальных путей за запуск (встроенные + пользовательские)
	maxTemplateFileSize   = 64 * 1024
	templateCalibration   = "__audit_tpl_probe_c4n7x2"
)

// Template — пассивный шаблон проверки.
type Template struct {
	ID                string      `json:"id"`
	Name              string      `json:"name"`
	Severity          string      `json:"severity"`
	Category          string      `json:"category"` // technology | exposure | misconfig
	Description       string      `json:"description"`
	Recommendation    string      `json:"recommendation"`
	CWE               string      `json:"cwe,omitempty"`
	SeverityRationale string      `json:"severity_rationale"`
	Status            string      `json:"status,omitempty"` // confirmed (по умолчанию) | potential
	Method            string      `json:"method"`           // GET | HEAD
	Paths             []string    `json:"paths"`
	Matchers          []Matcher   `json:"matchers"`
	MatchersCondition string      `json:"matchers_condition,omitempty"` // and (по умолчанию) | or
	Extractors        []Extractor `json:"extractors,omitempty"`

	source string // embedded:<file> | <путь к пользовательскому файлу>
}

// Matcher — условие на ответ.
type Matcher struct {
	Type            string   `json:"type"`           // status | word | regex | header
	Part            string   `json:"part,omitempty"` // body (по умолчанию) | header | all
	Values          []string `json:"values"`
	Condition       string   `json:"condition,omitempty"` // or (по умолчанию) | and — между values
	Negative        bool     `json:"negative,omitempty"`
	CaseInsensitive bool     `json:"case_insensitive,omitempty"`

	res    []*regexp.Regexp
	status []int
}

// Extractor — извлечение значения (версии) регулярным выражением.
type Extractor struct {
	Type         string `json:"type"`           // regex
	Part         string `json:"part,omitempty"` // body (по умолчанию) | header
	Pattern      string `json:"pattern"`
	Group        int    `json:"group,omitempty"`         // группа значения (если version_group не задан)
	Product      string `json:"product,omitempty"`       // имя продукта или "$N" — группа регулярного выражения
	VersionGroup int    `json:"version_group,omitempty"` // группа версии

	re *regexp.Regexp
}

var (
	templateIDRe      = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{1,63}$")
	templateVersionRe = regexp.MustCompile("^[0-9]{1,6}(\\.[0-9]{1,6}){1,3}([.+-]?[0-9A-Za-z]{1,16})?$")
	productGroupRe    = regexp.MustCompile("^\\$([0-9])$")
	templateSeverity  = map[string]model.Severity{"info": model.SeverityInfo, "low": model.SeverityLow, "medium": model.SeverityMedium, "high": model.SeverityHigh, "critical": model.SeverityCritical}
	templateCategory  = map[string]bool{"technology": true, "exposure": true, "misconfig": true}
)

// cleanTemplatePath проверяет путь шаблона: только относительный путь внутри префикса цели, без query/fragment,
// обхода каталогов, схем и закодированных разделителей.
func cleanTemplatePath(p string) (string, error) {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, "/")
	low := strings.ToLower(p)
	switch {
	case p == "":
		return "", errors.New("пустой путь (корень цели проверяют другие модули)")
	case len(p) > 128:
		return "", errors.New("путь длиннее 128 символов")
	case strings.Contains(low, "://") || strings.HasPrefix(low, "//"):
		return "", errors.New("абсолютные URL запрещены")
	case strings.ContainsAny(p, "?#\\ \t\r\n"):
		return "", errors.New("query, fragment, пробелы и обратные слэши запрещены")
	case strings.Contains(low, "%2e") || strings.Contains(low, "%2f") || strings.Contains(low, "%5c"):
		return "", errors.New("закодированные точки и слэши запрещены")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." {
			return "", errors.New("сегменты «.» и «..» запрещены")
		}
	}
	return p, nil
}

// validate проверяет шаблон и компилирует регулярные выражения.
func (t *Template) validate() error {
	if !templateIDRe.MatchString(t.ID) {
		return fmt.Errorf("id %q: допустимы a-z, 0-9, «.», «_», «-» (2–64 символа)", t.ID)
	}
	e := func(format string, a ...any) error {
		return fmt.Errorf("шаблон %s: %s", t.ID, fmt.Sprintf(format, a...))
	}
	if strings.TrimSpace(t.Name) == "" || strings.TrimSpace(t.Description) == "" || strings.TrimSpace(t.Recommendation) == "" || strings.TrimSpace(t.SeverityRationale) == "" {
		return e("обязательны name, description, recommendation и severity_rationale")
	}
	t.Severity = strings.ToLower(strings.TrimSpace(t.Severity))
	if _, ok := templateSeverity[t.Severity]; !ok {
		return e("severity %q: допустимы info, low, medium, high, critical", t.Severity)
	}
	t.Category = strings.ToLower(strings.TrimSpace(t.Category))
	if !templateCategory[t.Category] {
		return e("category %q: допустимы technology, exposure, misconfig", t.Category)
	}
	switch strings.ToLower(t.Status) {
	case "", string(model.StatusConfirmed):
		t.Status = string(model.StatusConfirmed)
	case string(model.StatusPotential):
		t.Status = string(model.StatusPotential)
	default:
		return e("status %q: допустимы confirmed или potential", t.Status)
	}
	t.Method = strings.ToUpper(strings.TrimSpace(t.Method))
	if t.Method == "" {
		t.Method = http.MethodGet
	}
	if t.Method != http.MethodGet && t.Method != http.MethodHead {
		return e("method %q запрещён: движок строго пассивный, допустимы только GET и HEAD", t.Method)
	}
	if len(t.Paths) == 0 || len(t.Paths) > maxTemplatePaths {
		return e("нужно от 1 до %d путей", maxTemplatePaths)
	}
	for i, p := range t.Paths {
		cp, err := cleanTemplatePath(p)
		if err != nil {
			return e("путь %q: %v", p, err)
		}
		t.Paths[i] = cp
	}
	switch strings.ToLower(t.MatchersCondition) {
	case "", "and":
		t.MatchersCondition = "and"
	case "or":
		t.MatchersCondition = "or"
	default:
		return e("matchers_condition %q: допустимы and или or", t.MatchersCondition)
	}
	if len(t.Matchers) == 0 {
		return e("нужен хотя бы один matcher")
	}
	content := false
	for i := range t.Matchers {
		m := &t.Matchers[i]
		if err := m.compile(t.Method); err != nil {
			return e("matcher %d: %v", i+1, err)
		}
		if !m.Negative && m.Type != "status" {
			content = true
		}
	}
	// Защита от SPA-fallback: одного кода статуса недостаточно — нужен хотя бы один позитивный matcher содержимого.
	if !content {
		return e("нужен хотя бы один не-negative matcher типа word, regex или header (код статуса не отличает реальный ресурс от SPA-fallback)")
	}
	for i := range t.Extractors {
		x := &t.Extractors[i]
		if err := x.compile(t.Method); err != nil {
			return e("extractor %d: %v", i+1, err)
		}
	}
	return nil
}

func normPart(p, method string) (string, error) {
	switch strings.ToLower(p) {
	case "", "body":
		if method == http.MethodHead {
			return "", errors.New("part body недоступна для метода HEAD")
		}
		return "body", nil
	case "header":
		return "header", nil
	case "all":
		return "all", nil
	}
	return "", fmt.Errorf("part %q: допустимы body, header, all", p)
}

func (m *Matcher) compile(method string) error {
	m.Type = strings.ToLower(strings.TrimSpace(m.Type))
	if len(m.Values) == 0 {
		return errors.New("пустой список values")
	}
	switch strings.ToLower(m.Condition) {
	case "", "or":
		m.Condition = "or"
	case "and":
		m.Condition = "and"
	default:
		return fmt.Errorf("condition %q: допустимы and или or", m.Condition)
	}
	switch m.Type {
	case "status":
		for _, v := range m.Values {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || n < 100 || n > 599 {
				return fmt.Errorf("status %q: ожидается код 100–599", v)
			}
			m.status = append(m.status, n)
		}
		return nil
	case "word", "regex":
		p, err := normPart(m.Part, method)
		if err != nil {
			return err
		}
		m.Part = p
		if m.Type == "regex" {
			for _, v := range m.Values {
				expr := v
				if m.CaseInsensitive {
					expr = "(?i)" + expr
				}
				re, err := regexp.Compile(expr)
				if err != nil {
					return fmt.Errorf("regex %q: %v", v, err)
				}
				m.res = append(m.res, re)
			}
		}
		return nil
	case "header":
		m.Part = "header"
		for _, v := range m.Values {
			name, _, _ := strings.Cut(v, ":")
			if strings.TrimSpace(name) == "" {
				return fmt.Errorf("header %q: ожидается «Имя» или «Имя: подстрока»", v)
			}
		}
		return nil
	}
	return fmt.Errorf("type %q: допустимы status, word, regex, header", m.Type)
}

func (x *Extractor) compile(method string) error {
	if strings.ToLower(x.Type) != "regex" {
		return fmt.Errorf("type %q: поддерживается только regex", x.Type)
	}
	x.Type = "regex"
	p, err := normPart(x.Part, method)
	if err != nil {
		return err
	}
	if p == "all" {
		return errors.New("part all для extractor не поддерживается (body или header)")
	}
	x.Part = p
	re, err := regexp.Compile(x.Pattern)
	if err != nil {
		return fmt.Errorf("pattern: %v", err)
	}
	x.re = re
	n := re.NumSubexp()
	vg := x.VersionGroup
	if vg == 0 {
		vg = x.Group
	}
	if vg < 0 || vg > n || x.Group < 0 || x.Group > n {
		return fmt.Errorf("номер группы вне диапазона (в выражении %d групп)", n)
	}
	if mg := productGroupRe.FindStringSubmatch(x.Product); mg != nil {
		if g, _ := strconv.Atoi(mg[1]); g < 1 || g > n {
			return fmt.Errorf("product %q ссылается на несуществующую группу", x.Product)
		}
	}
	return nil
}

// tplResponse — один полученный ответ (общий для всех шаблонов, смотрящих на этот путь).
type tplResponse struct {
	url     string
	method  string
	status  int
	header  http.Header
	body    []byte
	hdrText string
}

func (r *tplResponse) part(p string) string {
	switch p {
	case "header":
		return r.hdrText
	case "all":
		return r.hdrText + "\n\n" + string(r.body)
	}
	return string(r.body)
}

func headerText(h http.Header) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k + ": " + v + "\n")
		}
	}
	return b.String()
}

// match применяет matcher (с учётом negative).
func (m *Matcher) match(r *tplResponse) bool {
	var hits []bool
	switch m.Type {
	case "status":
		ok := false
		for _, s := range m.status {
			if r.status == s {
				ok = true
			}
		}
		hits = []bool{ok}
	case "word":
		text := r.part(m.Part)
		if m.CaseInsensitive {
			text = strings.ToLower(text)
		}
		for _, v := range m.Values {
			if m.CaseInsensitive {
				v = strings.ToLower(v)
			}
			hits = append(hits, strings.Contains(text, v))
		}
	case "regex":
		text := r.part(m.Part)
		for _, re := range m.res {
			hits = append(hits, re.MatchString(text))
		}
	case "header":
		for _, v := range m.Values {
			name, want, hasWant := strings.Cut(v, ":")
			vals, present := r.header[http.CanonicalHeaderKey(strings.TrimSpace(name))]
			ok := present
			if present && hasWant {
				want = strings.TrimSpace(want)
				ok = false
				for _, hv := range vals {
					if m.CaseInsensitive {
						if strings.Contains(strings.ToLower(hv), strings.ToLower(want)) {
							ok = true
						}
					} else if strings.Contains(hv, want) {
						ok = true
					}
				}
			}
			hits = append(hits, ok)
		}
	}
	res := m.Condition == "and"
	for _, h := range hits {
		if m.Condition == "and" {
			res = res && h
		} else {
			res = res || h
		}
	}
	if m.Negative {
		return !res
	}
	return res
}

// matches применяет все matchers шаблона.
func (t *Template) matches(r *tplResponse) bool {
	if t.MatchersCondition == "or" {
		for i := range t.Matchers {
			if t.Matchers[i].match(r) {
				return true
			}
		}
		return false
	}
	for i := range t.Matchers {
		if !t.Matchers[i].match(r) {
			return false
		}
	}
	return true
}

type extracted struct {
	product string
	version string
}

// extract возвращает извлечённые значения; версия обязана быть похожей на номер версии.
func (t *Template) extract(r *tplResponse) []extracted {
	var out []extracted
	for i := range t.Extractors {
		x := &t.Extractors[i]
		m := x.re.FindStringSubmatch(r.part(x.Part))
		if m == nil {
			continue
		}
		vg := x.VersionGroup
		if vg == 0 {
			vg = x.Group
		}
		ver := strings.TrimPrefix(strings.TrimSpace(m[vg]), "v")
		if !templateVersionRe.MatchString(ver) {
			continue
		}
		prod := strings.TrimSpace(x.Product)
		if mg := productGroupRe.FindStringSubmatch(prod); mg != nil {
			g, _ := strconv.Atoi(mg[1])
			prod = strings.TrimSpace(m[g])
		}
		if len(prod) > 60 {
			prod = prod[:60]
		}
		out = append(out, extracted{product: prod, version: ver})
	}
	return out
}

// parseTemplates разбирает JSON (один объект или массив) и валидирует шаблоны.
func parseTemplates(data []byte, source string) ([]*Template, error) {
	trim := strings.TrimSpace(string(data))
	var list []*Template
	dec := json.NewDecoder(strings.NewReader(trim))
	dec.DisallowUnknownFields() // опечатка в имени поля (например «matcher») — ошибка, а не молча игнорируемое условие
	if strings.HasPrefix(trim, "[") {
		if err := dec.Decode(&list); err != nil {
			return nil, fmt.Errorf("%s: %v", source, err)
		}
	} else {
		var t Template
		if err := dec.Decode(&t); err != nil {
			return nil, fmt.Errorf("%s: %v", source, err)
		}
		list = []*Template{&t}
	}
	for _, t := range list {
		if t == nil {
			return nil, fmt.Errorf("%s: пустой шаблон", source)
		}
		t.source = source
		if err := t.validate(); err != nil {
			return nil, fmt.Errorf("%s: %v", source, err)
		}
	}
	return list, nil
}

// BuiltinTemplates возвращает встроенные шаблоны (go:embed internal/checks/templates/*.json).
func BuiltinTemplates() ([]*Template, error) {
	names, err := fs.Glob(builtinTemplatesFS, "templates/*.json")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var all []*Template
	for _, n := range names {
		b, err := builtinTemplatesFS.ReadFile(n)
		if err != nil {
			return nil, err
		}
		ts, err := parseTemplates(b, "embedded:"+path.Base(n))
		if err != nil {
			return nil, err
		}
		all = append(all, ts...)
	}
	return all, nil
}

// LoadTemplatesDir загружает пользовательские шаблоны *.json из каталога (без рекурсии).
func LoadTemplatesDir(dir string) ([]*Template, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("в каталоге %s нет файлов *.json", dir)
	}
	sort.Strings(names)
	var all []*Template
	for _, n := range names {
		st, err := os.Stat(n)
		if err != nil {
			return nil, err
		}
		if st.Size() > maxTemplateFileSize {
			return nil, fmt.Errorf("%s: файл больше %d байт", n, maxTemplateFileSize)
		}
		b, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		ts, err := parseTemplates(b, n)
		if err != nil {
			return nil, err
		}
		all = append(all, ts...)
	}
	return all, nil
}

// TemplateAudit — модуль template_audit. Нулевое значение использует только встроенные шаблоны.
type TemplateAudit struct {
	templates []*Template
	err       error
}

// NewTemplateAudit — встроенные шаблоны + пользовательские из каталога dir (пусто — только встроенные).
// Дубликат id, неверный метод или путь — ошибка (CLI завершится с кодом 2).
func NewTemplateAudit(dir string) (TemplateAudit, error) {
	ts, err := BuiltinTemplates()
	if err != nil {
		return TemplateAudit{}, err
	}
	if dir != "" {
		extra, err := LoadTemplatesDir(dir)
		if err != nil {
			return TemplateAudit{}, err
		}
		ts = append(ts, extra...)
	}
	seen := map[string]string{}
	for _, t := range ts {
		if prev, dup := seen[t.ID]; dup {
			return TemplateAudit{}, fmt.Errorf("дубликат id шаблона %q (%s и %s)", t.ID, prev, t.source)
		}
		seen[t.ID] = t.source
	}
	return TemplateAudit{templates: ts}, nil
}

// Name — имя модуля.
func (TemplateAudit) Name() string { return templateAuditName }

// Templates — загруженные шаблоны (для -list-checks и тестов).
func (a TemplateAudit) Templates() []*Template {
	if a.templates == nil {
		ts, _ := BuiltinTemplates()
		return ts
	}
	return a.templates
}

// exposurePathSet — пути, которые уже опрашивает exposure_audit (template_audit их не дублирует).
func exposurePathSet() map[string]bool {
	s := map[string]bool{}
	for _, p := range exposureProbes {
		s[strings.ToLower(strings.Trim(p.path, "/"))] = true
	}
	return s
}

// Run выполняет шаблоны: калибровка soft-404, один запрос на уникальный путь, сопоставление, извлечение версий.
func (a TemplateAudit) Run(ctx context.Context, target model.Target, cfg Config) (res model.CheckResult) {
	start := time.Now()
	res = model.CheckResult{Module: templateAuditName, Status: model.CheckOK, Findings: []model.Finding{}, Services: []model.ServiceInfo{}}
	bo := &backoffTracker{}
	defer func() { bo.apply(&res); res.DurationMs = time.Since(start).Milliseconds() }()
	lim := func(s string, partial bool) {
		res.Limitation = joinLim(res.Limitation, s)
		if partial && res.Status == model.CheckOK {
			res.Status = model.CheckPartial
		}
	}
	if err := ctx.Err(); err != nil {
		res.Status, res.Error = model.CheckError, "проверка не запускалась: "+err.Error()
		return res
	}
	templates := a.Templates()
	if a.templates == nil && len(templates) == 0 {
		res.Status, res.Error = model.CheckError, "встроенные шаблоны не загружены"
		return res
	}
	prefix, sub, err := targetPrefix(target)
	if err != nil {
		res.Status, res.Error = model.CheckError, "некорректный URL цели: "+err.Error()
		return res
	}
	if sub {
		lim("Пути шаблонов проверялись строго внутри префикса URL цели; корневые пути хоста вне префикса не опрашивались", false)
	}
	port := urlPort(prefix.Scheme, prefix.Port(), target.TargetPort)
	expo := exposurePathSet()

	// План запросов: уникальный путь -> метод (GET, если хоть одному шаблону нужно тело или он объявлен GET).
	type planItem struct {
		rel    string
		method string
		tpls   []*Template
	}
	var plan []*planItem
	byPath := map[string]*planItem{}
	var skippedExpo []string
	for _, t := range templates {
		for _, p := range t.Paths {
			key := strings.ToLower(p)
			if expo[key] {
				skippedExpo = append(skippedExpo, t.ID+":"+p)
				continue
			}
			it := byPath[key]
			if it == nil {
				if len(plan) >= maxTemplateUniquePath {
					lim(fmt.Sprintf("превышен лимит %d уникальных путей шаблонов: путь %s (%s) не проверялся", maxTemplateUniquePath, p, t.ID), false)
					continue
				}
				it = &planItem{rel: p, method: http.MethodHead}
				byPath[key] = it
				plan = append(plan, it)
			}
			if t.Method == http.MethodGet {
				it.method = http.MethodGet
			}
			it.tpls = append(it.tpls, t)
		}
	}
	if len(skippedExpo) > 0 {
		lim("пути, которые уже опрашивает exposure_audit, шаблонами не запрашивались (без дублей запросов и находок): "+strings.Join(skippedExpo, ", "), false)
	}
	if len(plan) == 0 {
		return res
	}
	f := &scopedFetcher{target: target, cfg: cfg, follow: false, bo: bo}
	probeURL := func(rel string) (*url.URL, bool) {
		u, perr := prefix.Parse(rel)
		if perr != nil || !scope.AllowRedirect(target, u) {
			return nil, false
		}
		return u, true
	}
	stop := func(err error) bool {
		if pausedOut(&res, err) {
			return true
		}
		if ctx.Err() != nil {
			lim("проверка прервана ("+ctx.Err().Error()+"): часть путей шаблонов не проверена, вывод об их отсутствии не делается", true)
			return true
		}
		return false
	}

	// Калибровка soft-404 (SPA-fallback): ответ на заведомо несуществующий путь.
	var calib *tplResponse
	var calibPaths []string
	if cu, ok := probeURL(templateCalibration); ok {
		resp, body, gerr := f.fetch(ctx, http.MethodGet, cu.String(), templateMaxBody)
		if gerr != nil {
			if stop(gerr) { // пауза по 429 или прерывание по таймауту модуля — partial
				return res
			}
			res.Status, res.Error = model.CheckError, "цель недоступна: "+gerr.Error()
			return res
		}
		calib = &tplResponse{url: cu.String(), status: resp.StatusCode, header: resp.Header, body: body}
		calibPaths = []string{cu.EscapedPath(), cu.Path}
	}
	if f.certFallback {
		lim("сертификат не прошёл проверку, ответы получены с отключённой проверкой; проблему сертификата фиксирует модуль tls_audit", true)
	}
	// Два отпечатка калибровки: с вырезанным полным путём (эхо пути в ответе) и с вырезанным сегментом.
	var calibHashFull, calibHashRel [32]byte
	if calib != nil {
		calibHashFull = normHash(calib.body, calibPaths...)
		calibHashRel = normHash(calib.body, templateCalibration)
	}

	type hit struct {
		urls []string
		ext  []extracted
		ev   []string
	}
	hits := map[string]*hit{}
	var order []*Template
	compSeen := map[string]bool{}
	for _, it := range plan {
		u, ok := probeURL(it.rel)
		if !ok {
			lim("путь "+it.rel+" вне scope и не проверялся", false)
			continue
		}
		resp, body, gerr := f.fetch(ctx, it.method, u.String(), templateMaxBody)
		if gerr != nil {
			if stop(gerr) {
				break
			}
			lim("путь "+it.rel+": запрос не выполнен ("+gerr.Error()+")", true)
			continue
		}
		r := &tplResponse{url: u.String(), method: it.method, status: resp.StatusCode, header: resp.Header, body: body, hdrText: headerText(resp.Header)}
		// Ответ, совпадающий с калибровочным (SPA отдаёт index.html на любой путь), не анализируется.
		if calib != nil && calib.status == r.status && it.method == http.MethodGet && len(body) > 0 &&
			(normHash(body, u.EscapedPath(), u.Path) == calibHashFull || normHash(body, it.rel) == calibHashRel) {
			continue
		}
		for _, t := range it.tpls {
			// Без явного matcher статуса засчитываются только ответы 2xx.
			hasStatus := false
			for _, m := range t.Matchers {
				if m.Type == "status" {
					hasStatus = true
				}
			}
			if !hasStatus && (r.status < 200 || r.status > 299) {
				continue
			}
			if !t.matches(r) {
				continue
			}
			h := hits[t.ID]
			if h == nil {
				h = &hit{}
				hits[t.ID] = h
				order = append(order, t)
			}
			h.urls = append(h.urls, fmt.Sprintf("%s %s -> HTTP %d (Content-Type: %s)", it.method, r.url, r.status, clipBasis(resp.Header.Get("Content-Type"), 60)))
			for _, x := range t.extract(r) {
				h.ext = append(h.ext, x)
				if x.product != "" {
					k := strings.ToLower(x.product + "|" + x.version)
					if !compSeen[k] {
						compSeen[k] = true
						res.Components = append(res.Components, model.ComponentInfo{Port: port, Product: x.product, Version: x.version,
							Kind: model.ComponentFromTemplate, Basis: "template " + t.ID + ": " + it.rel})
					}
					h.ev = append(h.ev, fmt.Sprintf("извлечено: %s %s (%s)", x.product, x.version, it.rel))
				} else {
					h.ev = append(h.ev, fmt.Sprintf("извлечена версия %s (%s)", x.version, it.rel))
				}
			}
		}
	}
	observed := time.Now().UTC()
	for _, t := range order {
		h := hits[t.ID]
		ev := strings.Join(h.urls, "; ")
		if len(h.ev) > 0 {
			ev += ". " + strings.Join(dedupStrings(h.ev), "; ")
		}
		ev += fmt.Sprintf(". Шаблон %s (%s)", t.ID, t.source)
		desc := t.Description
		if t.CWE != "" {
			desc += " (" + t.CWE + ")"
		}
		fd := model.Finding{
			TargetURL: target.NormalizedURL, Component: t.Name, Port: port, Title: t.Name, Description: desc,
			Status: model.FindingStatus(t.Status), Severity: templateSeverity[t.Severity],
			SeverityRationale: t.SeverityRationale + " CVSS не присваивается (нет CVE).",
			Evidence:          ev, Recommendation: t.Recommendation, Category: "template:" + t.Category,
			Module: templateAuditName, ObservedAt: observed,
		}
		fd.ID = model.MakeFindingID("TPL", fd)
		res.Findings = append(res.Findings, fd)
	}
	return res
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
