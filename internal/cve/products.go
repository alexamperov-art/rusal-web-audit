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
	"jquery": "jQuery", "bootstrap": "Bootstrap", "lodash": "Lodash", "angularjs": "AngularJS", "moment": "Moment.js",
	"ckeditor": "CKEditor", "swagger_ui": "Swagger UI", "vue": "Vue.js", "react": "React", "jenkins": "Jenkins",
	"grafana": "Grafana", "wordpress": "WordPress", "drupal": "Drupal", "joomla": "Joomla", "mediawiki": "MediaWiki",
	"typo3": "TYPO3", "ghost": "Ghost", "squid": "Squid", "varnish": "Varnish", "jetty": "Jetty",
	"spring_boot": "Spring Boot", "golang": "Go", "prometheus": "Prometheus",
}

// componentProducts — отображаемое имя пассивно найденного компонента (model.ComponentInfo.Product,
// а также Component у находок о раскрытии версии в доп. заголовках) -> каноничное имя продукта.
// Отдельно от aliasTable, чтобы короткие имена (react, vue, ghost …) не искались в произвольном тексте баннеров.
var componentProducts = map[string]string{
	"jquery": "jquery", "bootstrap": "bootstrap", "lodash": "lodash", "angularjs": "angularjs", "moment.js": "moment",
	"ckeditor": "ckeditor", "swagger ui": "swagger_ui", "vue.js": "vue", "react": "react", "jenkins": "jenkins",
	"grafana": "grafana", "wordpress": "wordpress", "drupal": "drupal", "joomla": "joomla", "mediawiki": "mediawiki",
	"typo3": "typo3", "ghost": "ghost", "squid": "squid", "varnish": "varnish", "jetty": "jetty",
	"nginx": "nginx", "apache http server": "apache_http_server", "apache tomcat": "tomcat",
	"asp.net": "asp.net", "asp.net mvc": "asp.net_mvc",
	// компоненты из шаблонов template_audit
	"spring boot": "spring_boot", "go": "golang", "prometheus": "prometheus",
}

// componentProduct возвращает каноничное имя продукта для отображаемого имени компонента.
func componentProduct(name string) (string, bool) {
	p, ok := componentProducts[strings.ToLower(strings.TrimSpace(name))]
	return p, ok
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
			re:      regexp.MustCompile("(?i)(?:^|[^a-z0-9_.])" + regexp.QuoteMeta(k) + "[ /_-]v?(\\d+(?:\\.\\d+)*[0-9A-Za-z_.+~-]*)"),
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

// Candidate — компонент, найденный пассивно: (product, version, port) + откуда взято.
// Одинаковая пара (product, version) на разных портах — разные кандидаты (у каждого свой Port и свидетельство);
// в находки Analyze они сводятся в одну на (product, version, CVE) с перечислением всех портов.
type Candidate struct {
	Product  string
	Version  string // как в баннере (после очистки)
	Ver      Version
	Port     int
	Evidence string
	Source   string
	Precise  bool // версия указана с достаточной точностью (иначе — неполная, сопоставляется как ветка)
}

// Collected — результат сбора кандидатов и всех компонентов с недостаточной точностью версии.
type Collected struct {
	Cands        []Candidate
	Unknown      []string // службы без версии
	Imprecise    []string // неполная версия (например, nginx 1.20 без patch) — сопоставляется только однозначно
	Unrecognized []string // версия/продукт не распознаны (nginx «1», «vsFTPd 3.0.5» вне покрытия и т. п.)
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

func normKey(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.NewReplacer("/", " ", "_", " ").Replace(s))), " ")
}

// Collect собирает кандидатов из TargetReport (services, находки раскрытия версий) БЕЗ новых запросов к цели
// и перечисляет все компоненты, точности версии которых недостаточно для выводов о CVE.
func Collect(rep model.TargetReport) Collected {
	var out Collected
	seen := map[string]bool{}     // product|version|port
	seenNote := map[string]bool{} // дедупликация строк ограничений
	note := func(list *[]string, key, text string) {
		if seenNote[key] {
			return
		}
		seenNote[key] = true
		*list = append(*list, text)
	}
	// add возвращает true, если строку удалось распознать как (продукт, версия).
	add := func(c Candidate, where string) bool {
		v, ok := ParseVersion(c.Version)
		if !ok {
			note(&out.Unrecognized, "u|"+c.Product+"|"+c.Version, fmt.Sprintf("%s «%s» (%s)", DisplayName(c.Product), clip(c.Version, 40), where))
			return false
		}
		c.Ver = v
		c.Precise = Precise(c.Product, v)
		if !c.Precise {
			note(&out.Imprecise, fmt.Sprintf("i|%s|%s|%d", c.Product, v.String(), c.Port), fmt.Sprintf("%s %s (%s)", DisplayName(c.Product), c.Version, where))
		}
		k := fmt.Sprintf("%s|%s|%d", c.Product, v.String(), c.Port)
		if seen[k] {
			return true
		}
		seen[k] = true
		out.Cands = append(out.Cands, c)
		return true
	}
	versionTexts := map[string]bool{} // тексты версий служб — чтобы не дублировать их по находкам
	for _, s := range rep.Services {
		if s.State != "" && s.State != "open" {
			continue
		}
		label := fmt.Sprintf("%d/%s", s.Port, s.Service)
		where := "порт " + label
		ev := fmt.Sprintf("служба %d/%s: версия «%s»", s.Port, s.Protocol, clip(s.Version, 80))
		if strings.TrimSpace(s.Basis) != "" {
			ev += " (основание: " + clip(s.Basis, 160) + ")"
		}
		got := 0
		matched := 0
		for _, f := range scan(s.Service + " " + s.Version) {
			matched++
			if add(Candidate{Product: f.Product, Version: f.Version, Port: s.Port, Evidence: ev, Source: "services"}, where) {
				got++
			}
		}
		// Основание содержит исходную строку заголовка Server целиком (например, «Werkzeug/2.0.3 Python/3.9.2»),
		// тогда как поле Version хранит только первый продукт.
		for _, f := range scan(s.Basis) {
			matched++
			if add(Candidate{Product: f.Product, Version: f.Version, Port: s.Port, Evidence: ev, Source: "services"}, where) {
				got++
			}
		}
		switch {
		case versionUnknown(s.Version) && got == 0:
			out.Unknown = append(out.Unknown, label)
		case !versionUnknown(s.Version) && matched == 0:
			note(&out.Unrecognized, "s|"+normKey(s.Version), fmt.Sprintf("«%s» (%s) — продукт не входит в покрытие сопоставления CVE или версия не распознана", clip(s.Version, 60), where))
		}
		if !versionUnknown(s.Version) {
			versionTexts[normKey(s.Version)] = true
		}
	}
	// Компоненты, пассивно извлечённые из уже полученных ответов (доп. заголовки, HTML, страницы ошибок).
	for _, c := range rep.Components {
		port := c.Port
		if port == 0 {
			port = rep.Target.TargetPort
		}
		where := fmt.Sprintf("компонент на порту %d", port)
		if versionUnknown(c.Version) {
			continue
		}
		ev := fmt.Sprintf("компонент %s %s на порту %d (основание: %s)", clip(c.Product, 40), clip(c.Version, 40), port, clip(c.Basis, 160))
		if p, ok := componentProduct(c.Product); ok {
			add(Candidate{Product: p, Version: c.Version, Port: port, Evidence: ev, Source: "components"}, where)
		} else {
			note(&out.Unrecognized, "c|"+normKey(c.Product+" "+c.Version), fmt.Sprintf("«%s %s» (%s) — продукт не входит в покрытие сопоставления CVE", clip(c.Product, 40), clip(c.Version, 40), where))
		}
		versionTexts[normKey(c.Version)] = true
	}
	for _, f := range rep.Findings {
		if f.Version == "" || f.Component == "" {
			continue
		}
		port := f.Port
		if port == 0 {
			port = rep.Target.TargetPort
		}
		where := fmt.Sprintf("находка модуля %s, порт %d", f.Module, port)
		text := f.Component + " " + f.Version
		fs := scan(text)
		if len(fs) == 0 {
			if p, ok := componentProduct(f.Component); ok && !versionUnknown(f.Version) {
				fs = []found{{p, strings.TrimSpace(f.Version)}}
			}
		}
		for _, fd := range fs {
			add(Candidate{Product: fd.Product, Version: fd.Version, Port: port, Source: "finding:" + f.Module,
				Evidence: fmt.Sprintf("находка модуля %s: %s %s (порт %d)", f.Module, clip(f.Component, 40), clip(f.Version, 40), port)}, where)
		}
		if len(fs) == 0 && !versionUnknown(f.Version) && !versionTexts[normKey(f.Version)] {
			note(&out.Unrecognized, "s|"+normKey(text), fmt.Sprintf("«%s» (%s) — продукт не входит в покрытие сопоставления CVE или версия не распознана", clip(text, 60), where))
		}
	}
	return out
}
