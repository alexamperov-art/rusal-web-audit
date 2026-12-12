// Package scope отвечает за разбор целей, фильтр портов и защиту от выхода за границы scope.
package scope

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"rusal-web-audit/internal/model"
)

// MaxPorts — предельное число портов в фильтре (защита от случайного «1-65535»).
const MaxPorts = 1000

var hostRe = regexp.MustCompile("^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$")

// ParsePortFilter разбирает значение флага -ports: "" | "80,443" | "8000-8010,443".
func ParsePortFilter(spec string) (model.PortFilter, error) {
	raw := strings.TrimSpace(spec)
	if raw == "" {
		return model.PortFilter{Mode: model.PortModeURLOnly, Raw: ""}, nil
	}
	set := map[int]struct{}{}
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return model.PortFilter{}, fmt.Errorf("пустой элемент в списке портов %q", raw)
		}
		if a, b, isRange := strings.Cut(tok, "-"); isRange {
			lo, err := parsePort(a)
			if err != nil {
				return model.PortFilter{}, fmt.Errorf("диапазон %q: %w", tok, err)
			}
			hi, err := parsePort(b)
			if err != nil {
				return model.PortFilter{}, fmt.Errorf("диапазон %q: %w", tok, err)
			}
			if lo > hi {
				return model.PortFilter{}, fmt.Errorf("диапазон %q: начало больше конца", tok)
			}
			if hi-lo+1 > MaxPorts {
				return model.PortFilter{}, fmt.Errorf("диапазон %q слишком большой (%d портов, максимум %d)", tok, hi-lo+1, MaxPorts)
			}
			for p := lo; p <= hi; p++ {
				set[p] = struct{}{}
			}
		} else {
			p, err := parsePort(tok)
			if err != nil {
				return model.PortFilter{}, fmt.Errorf("порт %q: %w", tok, err)
			}
			set[p] = struct{}{}
		}
		if len(set) > MaxPorts {
			return model.PortFilter{}, fmt.Errorf("слишком много портов в фильтре (больше %d)", MaxPorts)
		}
	}
	ports := make([]int, 0, len(set))
	for p := range set {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return model.PortFilter{Mode: model.PortModeCustom, Ports: ports, Raw: raw}, nil
}

func parsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("не число")
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("вне диапазона 1..65535")
	}
	return n, nil
}

func defaultPort(scheme string) int {
	if scheme == "https" {
		return 443
	}
	return 80
}

// ParseTarget валидирует и нормализует URL, считает AllowedPorts.
//
// Режим url_only: AllowedPorts = [порт из URL или 80/443].
// Режим custom: AllowedPorts = фильтр + порт из URL (порт цели всегда в scope).
func ParseTarget(rawURL string, pf model.PortFilter) (model.Target, error) {
	raw := strings.TrimSpace(rawURL)
	t := model.Target{RawURL: rawURL}
	if raw == "" {
		return t, fmt.Errorf("пустой URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return t, fmt.Errorf("некорректный URL: %v", err)
	}
	if u.Scheme == "" {
		return t, fmt.Errorf("в URL нет схемы (нужно http:// или https://)")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return t, fmt.Errorf("схема %q не поддерживается (разрешены http и https)", u.Scheme)
	}
	if u.User != nil {
		return t, fmt.Errorf("учётные данные в URL не допускаются")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return t, fmt.Errorf("в URL не указан хост")
	}
	if net.ParseIP(host) == nil && !hostRe.MatchString(host) {
		return t, fmt.Errorf("недопустимое имя хоста %q (только ASCII; для IDN используйте punycode)", host)
	}
	port := defaultPort(scheme)
	explicit := false
	if ps := u.Port(); ps != "" {
		p, err := parsePort(ps)
		if err != nil {
			return t, fmt.Errorf("порт в URL %q: %w", ps, err)
		}
		port = p
		explicit = p != defaultPort(scheme)
	}
	hostForURL := host
	if strings.Contains(host, ":") { // IPv6
		hostForURL = "[" + host + "]"
	}
	authority := hostForURL
	if explicit {
		authority = net.JoinHostPort(host, strconv.Itoa(port))
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	norm := scheme + "://" + authority + path
	if u.RawQuery != "" {
		norm += "?" + u.RawQuery
	}

	t.NormalizedURL = norm
	t.Scheme = scheme
	t.Host = host
	t.TargetPort = port
	t.AllowedPorts = allowedPorts(port, pf)
	return t, nil
}

func allowedPorts(targetPort int, pf model.PortFilter) []int {
	if pf.Mode != model.PortModeCustom {
		return []int{targetPort}
	}
	set := map[int]struct{}{targetPort: {}}
	for _, p := range pf.Ports {
		set[p] = struct{}{}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// SameHost сообщает, можно ли следовать редиректу base -> next без выхода за scope:
// имя хоста должно совпадать; порт — тот же, либо стандартный порт схемы
// (допускает классический http://host -> https://host).
func SameHost(base *url.URL, next *url.URL) bool {
	if base == nil || next == nil {
		return false
	}
	norm := func(h string) string { return strings.TrimSuffix(strings.ToLower(h), ".") }
	if norm(base.Hostname()) == "" || norm(base.Hostname()) != norm(next.Hostname()) {
		return false
	}
	effPort := func(u *url.URL) int {
		if p := u.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil {
				return -1
			}
			return n
		}
		return defaultPort(strings.ToLower(u.Scheme))
	}
	nextScheme := strings.ToLower(next.Scheme)
	if nextScheme != "http" && nextScheme != "https" {
		return false
	}
	np := effPort(next)
	return np == effPort(base) || np == defaultPort(nextScheme)
}

// effectivePort возвращает порт URL с учётом стандартных 80/443.
func effectivePort(u *url.URL) int {
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return -1
		}
		return n
	}
	return defaultPort(strings.ToLower(u.Scheme))
}

// AllowRedirect решает, можно ли следовать редиректу на next, не выходя за scope цели:
//   - хост совпадает с target.Host (без учёта регистра);
//   - схема только http/https;
//   - эффективный порт (с учётом 80/443 по умолчанию) входит в target.AllowedPorts;
//   - если у цели есть путь (не "" и не "/"), путь next должен лежать внутри него
//     (защита от перехода /team-03/app1 -> /team-04/app2 на общем прокси).
func AllowRedirect(target model.Target, next *url.URL) bool {
	if next == nil {
		return false
	}
	norm := func(h string) string { return strings.TrimSuffix(strings.ToLower(h), ".") }
	if norm(next.Hostname()) == "" || norm(next.Hostname()) != norm(target.Host) {
		return false
	}
	sch := strings.ToLower(next.Scheme)
	if sch != "http" && sch != "https" {
		return false
	}
	port := effectivePort(next)
	okPort := false
	for _, p := range target.AllowedPorts {
		if p == port {
			okPort = true
			break
		}
	}
	if !okPort {
		return false
	}
	nextEsc := next.EscapedPath()
	if base, err := url.Parse(target.NormalizedURL); err == nil {
		// Сравниваем по EscapedPath(): закодированные разделители (%2f, %5c) и точки (%2e)
		// не должны превращаться в обход префикса пути цели.
		prefix := strings.TrimRight(path.Clean("/"+normPercent(base.EscapedPath())), "/")
		np := path.Clean("/" + normPercent(nextEsc))
		if prefix != "" {
			if np != prefix && !strings.HasPrefix(np, prefix+"/") {
				return false
			}
			// закодированные разделители допустимы только внутри самого префикса цели
			if hasEncodedSeparator(np[len(prefix):]) {
				return false
			}
			return true
		}
	}
	if hasEncodedSeparator(normPercent(nextEsc)) {
		return false
	}
	return true
}

// normPercent приводит шестнадцатеричные цифры после «%» к верхнему регистру (%2f == %2F).
func normPercent(p string) string {
	b := []byte(p)
	for i := 0; i+2 < len(b); i++ {
		if b[i] != '%' {
			continue
		}
		for j := i + 1; j <= i+2; j++ {
			if b[j] >= 'a' && b[j] <= 'f' {
				b[j] -= 'a' - 'A'
			}
		}
		i += 2
	}
	return string(b)
}

// hasEncodedSeparator сообщает о закодированных «/» (%2F), «\\» (%5C), «.» (%2E) или обратной косой в пути.
func hasEncodedSeparator(p string) bool {
	u := strings.ToUpper(p)
	return strings.Contains(u, "%2F") || strings.Contains(u, "%5C") || strings.Contains(u, "%2E") || strings.Contains(p, "\\")
}
