// Package model содержит общие типы данных сканера: находки, цели, отчёты.
package model

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Severity — уровень критичности находки.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// AllSeverities — все уровни по убыванию критичности.
var AllSeverities = []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}

// Weight возвращает вес для сортировки (чем больше, тем критичнее). Неизвестное значение = 0.
func (s Severity) Weight() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	}
	return 0
}

// Valid сообщает, что значение входит в допустимый набор.
func (s Severity) Valid() bool { return s.Weight() > 0 }

// Label — русская подпись для отчётов.
func (s Severity) Label() string {
	switch s {
	case SeverityCritical:
		return "Критическая"
	case SeverityHigh:
		return "Высокая"
	case SeverityMedium:
		return "Средняя"
	case SeverityLow:
		return "Низкая"
	case SeverityInfo:
		return "Информационная"
	}
	return string(s)
}

// FindingStatus — степень уверенности в находке.
type FindingStatus string

const (
	StatusConfirmed  FindingStatus = "confirmed"   // подтверждённое нарушение (есть технические свидетельства)
	StatusPotential  FindingStatus = "potential"   // потенциальная уязвимость (нужна ручная проверка)
	StatusInfo       FindingStatus = "info"        // информационное наблюдение
	StatusNotChecked FindingStatus = "not_checked" // проверка не выполнена (с указанием причины)
)

// Label — русская подпись статуса.
func (s FindingStatus) Label() string {
	switch s {
	case StatusConfirmed:
		return "Подтверждено"
	case StatusPotential:
		return "Потенциальная уязвимость"
	case StatusInfo:
		return "Информация"
	case StatusNotChecked:
		return "Не проверялось"
	}
	return string(s)
}

// Finding — одна находка. CVSSv31 заполняется ТОЛЬКО при наличии CVE; для остальных nil + SeverityRationale.
type Finding struct {
	ID                string        `json:"id"`
	TargetURL         string        `json:"target_url"`
	Component         string        `json:"component"`
	Version           string        `json:"version,omitempty"`
	Port              int           `json:"port,omitempty"` // порт, к которому относится находка (0 — не привязана к порту)
	Title             string        `json:"title"`
	Description       string        `json:"description"`
	Status            FindingStatus `json:"status"`
	Severity          Severity      `json:"severity"`
	SeverityRationale string        `json:"severity_rationale"`
	CVE               []string      `json:"cve,omitempty"`
	CVSSv31           *float64      `json:"cvss_v31,omitempty"`
	CVSSVector        string        `json:"cvss_vector,omitempty"` // вектор CVSS:3.1/... (только вместе с CVE/CVSS)
	CVSSSource        string        `json:"cvss_source,omitempty"`
	Evidence          string        `json:"evidence"`
	Recommendation    string        `json:"recommendation"`
	Category          string        `json:"category,omitempty"` // например "cve" для находок стадии cve_lookup
	Module            string        `json:"module"`
	ObservedAt        time.Time     `json:"observed_at"`
}

// PortFilter — фильтр сканируемых портов (-ports).
type PortFilter struct {
	Mode  string `json:"mode"`  // "url_only" | "custom"
	Ports []int  `json:"ports"` // пусто для url_only
	Raw   string `json:"raw"`   // исходная строка флага
	// CSVPorts: у части целей порты заданы в файле (http_port, https_port, extra_port) и отличаются от порта URL.
	CSVPorts bool `json:"csv_ports,omitempty"`
}

const (
	PortModeURLOnly = "url_only"
	PortModeCustom  = "custom"
)

// Target — нормализованная цель сканирования.
type Target struct {
	RawURL        string `json:"raw_url"`
	NormalizedURL string `json:"normalized_url"`
	Scheme        string `json:"scheme"`
	Host          string `json:"host"` // без порта и без скобок IPv6
	TargetPort    int    `json:"target_port"`
	AllowedPorts  []int  `json:"allowed_ports"`        // порты, разрешённые для сетевых проверок
	HTTPSPort     int    `json:"https_port,omitempty"` // HTTPS-порт из колонки https_port в CSV (0 — не задан); проверяется только если входит в AllowedPorts
}

var slugBad = regexp.MustCompile("[^a-z0-9.-]+")

// Slug — стабильное имя файла отчёта для цели (уникально в рамках пакета).
func (t Target) Slug() string {
	host := strings.Trim(slugBad.ReplaceAllString(strings.ToLower(t.Host), "-"), "-")
	if host == "" {
		host = "target"
	}
	s := fmt.Sprintf("%s_%s_%d", t.Scheme, host, t.TargetPort)
	// Если в URL есть путь/запрос — добавляем короткий хеш, чтобы не было коллизий.
	if i := strings.Index(t.NormalizedURL, "://"); i >= 0 {
		rest := t.NormalizedURL[i+3:]
		if j := strings.IndexAny(rest, "/?"); j >= 0 && rest[j:] != "/" {
			sum := sha1.Sum([]byte(t.NormalizedURL))
			s += "_" + hex.EncodeToString(sum[:])[:8]
		}
	}
	return s
}

// ServiceInfo — обнаруженная сетевая служба.
type ServiceInfo struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Service  string `json:"service"`
	Version  string `json:"version,omitempty"`
	Basis    string `json:"basis"` // на чём основано определение (баннер, заголовок, ...)
	State    string `json:"state"` // open | closed | filtered | unknown
}

// ComponentInfo — компонент ПО, пассивно определённый по уже полученному ответу цели
// (дополнительные HTTP-заголовки, HTML главной страницы, подпись стандартной страницы ошибки).
// Компоненты читает стадия cve_lookup; новых запросов для их определения не выполняется.
type ComponentInfo struct {
	Port    int    `json:"port"`
	Product string `json:"product"` // человекочитаемое имя (jQuery, WordPress, Jenkins, nginx …)
	Version string `json:"version"` // версия ровно в том виде, в каком она указана в источнике
	Kind    string `json:"kind"`    // header | html-meta | html-asset | error-page
	Basis   string `json:"basis"`   // откуда взято, например «HTML <script src>: jquery-3.4.1.min.js»
}

// Виды источников ComponentInfo.
const (
	ComponentFromHeader    = "header"
	ComponentFromHTMLMeta  = "html-meta"
	ComponentFromHTMLAsset = "html-asset"
	ComponentFromErrorPage = "error-page"
	ComponentFromTemplate  = "template" // извлечено пассивным шаблоном template_audit
)

// Статусы выполнения модуля проверки.
const (
	CheckOK      = "ok"
	CheckPartial = "partial"
	CheckError   = "error"
	CheckSkipped = "skipped"
)

// CheckResult — результат работы одного модуля.
type CheckResult struct {
	Module     string          `json:"module"`
	Status     string          `json:"status"` // ok | partial | error | skipped
	Findings   []Finding       `json:"findings"`
	Services   []ServiceInfo   `json:"services"`
	Components []ComponentInfo `json:"components,omitempty"`
	Limitation string          `json:"limitation,omitempty"`
	Error      string          `json:"error,omitempty"`
	DurationMs int64           `json:"duration_ms"`
}

// Статусы цели в итоговом отчёте.
const (
	TargetOK      = "ok"      // все модули отработали
	TargetPartial = "partial" // часть модулей завершилась с ограничениями/ошибкой
	TargetFailed  = "failed"  // ни один модуль не дал результата
)

// TargetReport — полный отчёт по одной цели.
type TargetReport struct {
	Target         Target           `json:"target"`
	Status         string           `json:"status"` // ok | partial | failed
	StartedAt      time.Time        `json:"started_at"`
	FinishedAt     time.Time        `json:"finished_at"`
	DurationMs     int64            `json:"duration_ms"`
	ChecksExecuted []string         `json:"checks_executed"`
	CheckResults   []CheckResult    `json:"check_results"`
	Services       []ServiceInfo    `json:"services"`
	Components     []ComponentInfo  `json:"components,omitempty"`
	Findings       []Finding        `json:"findings"`
	Limitations    []string         `json:"limitations"`
	SummaryCounts  map[Severity]int `json:"summary_counts"`
}

// TargetSummaryRow — строка сводной таблицы по цели.
type TargetSummaryRow struct {
	URL           string           `json:"url"`
	Host          string           `json:"host"`
	Port          int              `json:"port"`
	Status        string           `json:"status"` // ok | partial | failed
	ReportSlug    string           `json:"report_slug"`
	FindingsBySev map[Severity]int `json:"findings_by_severity"`
	TotalFindings int              `json:"total_findings"`
	Services      []ServiceInfo    `json:"services"`
	DurationMs    int64            `json:"duration_ms"`
	Limitations   []string         `json:"limitations,omitempty"`
	Error         string           `json:"error,omitempty"`
}

// SummaryReport — сводный отчёт по пакету URL из файла.
type SummaryReport struct {
	GeneratedAt             time.Time          `json:"generated_at"`
	SourceFile              string             `json:"source_file"`
	PortFilter              PortFilter         `json:"port_filter"`
	TotalTargets            int                `json:"total_targets"`
	SucceededTargets        int                `json:"succeeded_targets"` // ok + partial
	FailedTargets           int                `json:"failed_targets"`
	TotalFindingsBySeverity map[Severity]int   `json:"total_findings_by_severity"`
	Targets                 []TargetSummaryRow `json:"targets"`
	TopPriorities           []Finding          `json:"top_priorities"`
	Limitations             []string           `json:"limitations"`
}

// MakeID строит стабильный идентификатор находки из префикса и частей.
func MakeID(prefix string, parts ...string) string {
	sum := sha1.Sum([]byte(strings.Join(parts, "\x00")))
	return prefix + "-" + hex.EncodeToString(sum[:])[:10]
}

// CVEKey — нормализованный ключ списка CVE (верхний регистр, без дублей, отсортирован).
func CVEKey(cve []string) string {
	seen := map[string]bool{}
	var out []string
	for _, c := range cve {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// MakeFindingID строит стабильный ID находки с учётом порта и нормализованного списка CVE,
// чтобы одинаковые проблемы на разных портах или с разными CVE не получали один ID.
func MakeFindingID(prefix string, f Finding) string {
	return MakeID(prefix, f.TargetURL, f.Component, f.Title, strconv.Itoa(f.Port), CVEKey(f.CVE))
}
