package cve

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"rusal-web-audit/internal/model"
)

// aliasTable: текстовый псевдоним (в баннерах/заголовках) -> каноничное имя продукта.
var aliasTable = map[string]string{
	"nginx":         "nginx",
	"microsoft-iis": "iis",
	"iis":           "iis",
	"apache httpd":  "apache_http_server",
	"apache":        "apache_http_server",
	"httpd":         "apache_http_server",
	"openssh":       "openssh",
	"asp.net":       "asp.net",
	"aspnet":        "asp.net",
	"aspnetmvc":     "asp.net_mvc",
	"python":        "python",
	"werkzeug":      "werkzeug",
	"django":        "django",
	"flask":         "flask",
	"gunicorn":      "gunicorn",
	"uvicorn":       "uvicorn",
	"mysql":         "mysql",
	"mariadb":       "mariadb",
	"postgresql":    "postgresql",
	"postgres":      "postgresql",
	"redis":         "redis",
	"php":           "php",
	"tomcat":        "tomcat",
	"node.js":       "nodejs",
	"nodejs":        "nodejs",
	"express":       "express",
}

// displayNames — как показывать компонент в отчёте.
var displayNames = map[string]string{
	"nginx": "nginx", "iis": "Microsoft IIS", "apache_http_server": "Apache HTTP Server", "openssh": "OpenSSH",
	"asp.net": "ASP.NET", "asp.net_mvc": "ASP.NET MVC", "python": "Python", "werkzeug": "Werkzeug", "django": "Django",
	"flask": "Flask", "gunicorn": "gunicorn", "uvicorn": "uvicorn", "mysql": "MySQL", "mariadb": "MariaDB",
	"postgresql": "PostgreSQL", "redis": "Redis", "php": "PHP", "tomcat": "Apache Tomcat", "nodejs": "Node.js", "express": "Express",
}

// DisplayName возвращает человекочитаемое имя продукта.
func DisplayName(product string) string {
	if d, ok := displayNames[product]; ok {
		return d
	}
	return product
}

type aliasRe struct {
	re      *regexp.Regexp
	product string
}

var aliasRes = func() []aliasRe {
	keys := make([]string, 0, len(aliasTable))
	for k := range aliasTable {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	out := make([]aliasRe, 0, len(keys))
	for _, k := range keys {
		out = append(out, aliasRe{
			re:      regexp.MustCompile("(?i)(?:^|[^a-z0-9_.])" + regexp.QuoteMeta(k) + "[ /_-]v?(\\d+(?:\\.\\d+)+[0-9A-Za-z_.+~-]*)"),
			product: aliasTable[k],
		})
	}
	return out
}()

type found struct{ Product, Version string }

// scan ищет в тексте пары «известный продукт + версия» (пассивно, только по уже собранным строкам).
func scan(text string) []found {
	var out []found
	seen := map[string]bool{}
	for _, a := range aliasRes {
		for _, m := range a.re.FindAllStringSubmatch(text, -1) {
			ver := strings.TrimRight(m[1], ".,;:+~-_")
			// MariaDB в протоколе MySQL представляется как «5.5.5-10.x.y-MariaDB».
			if strings.HasPrefix(ver, "5.5.5-") && strings.Contains(strings.ToLower(ver), "mariadb") {
				ver = strings.TrimPrefix(ver, "5.5.5-")
			}
			k := a.product + "|" + ver
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, found{a.product, ver})
		}
	}
	return out
}

// Candidate — компонент, найденный пассивно: (product, version) + откуда взято.
type Candidate struct {
	Product  string
	Version  string // как в баннере (после очистки)
	Ver      Version
	Port     int
	Evidence string
	Source   string
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func versionUnknown(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || v == "unknown" || v == "n/a" || v == "-" || v == "none" {
		return true
	}
	return !strings.ContainsAny(v, "0123456789")
}

// Collect собирает кандидатов из TargetReport (services, находки раскрытия версий) БЕЗ новых запросов к цели.
// Второе значение — список служб, у которых версия не определена (по ним выводы о CVE не делаются).
func Collect(rep model.TargetReport) ([]Candidate, []string) {
	var cands []Candidate
	seen := map[string]bool{}
	add := func(c Candidate) bool {
		v, ok := ParseVersion(c.Version)
		if !ok {
			return false
		}
		c.Ver = v
		k := c.Product + "|" + v.String()
		if seen[k] {
			return true
		}
		seen[k] = true
		cands = append(cands, c)
		return true
	}
	var unknown []string
	for _, s := range rep.Services {
		if s.State != "" && s.State != "open" {
			continue
		}
		label := fmt.Sprintf("%d/%s", s.Port, s.Service)
		ev := fmt.Sprintf("служба %d/%s: версия «%s»", s.Port, s.Protocol, clip(s.Version, 80))
		if strings.TrimSpace(s.Basis) != "" {
			ev += " (основание: " + clip(s.Basis, 160) + ")"
		}
		got := 0
		for _, f := range scan(s.Service + " " + s.Version) {
			if add(Candidate{Product: f.Product, Version: f.Version, Port: s.Port, Evidence: ev, Source: "services"}) {
				got++
			}
		}
		{
			// Основание содержит исходную строку заголовка Server целиком (например, «Werkzeug/2.0.3 Python/3.9.2»),
			// тогда как поле Version хранит только первый продукт.
			for _, f := range scan(s.Basis) {
				if add(Candidate{Product: f.Product, Version: f.Version, Port: s.Port, Evidence: ev, Source: "services"}) {
					got++
				}
			}
		}
		if got == 0 && versionUnknown(s.Version) {
			unknown = append(unknown, label)
		}
	}
	for _, f := range rep.Findings {
		if f.Version == "" || f.Component == "" {
			continue
		}
		for _, fd := range scan(f.Component + " " + f.Version) {
			port := f.Port
			if port == 0 {
				port = rep.Target.TargetPort
			}
			add(Candidate{Product: fd.Product, Version: fd.Version, Port: port, Source: "finding:" + f.Module,
				Evidence: fmt.Sprintf("находка модуля %s: %s %s (порт %d)", f.Module, clip(f.Component, 40), clip(f.Version, 40), port)})
		}
	}
	return cands, unknown
}
