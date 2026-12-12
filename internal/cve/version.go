// Package cve сопоставляет обнаруженные пассивно технологии (product, version) с CVE и реальным CVSS v3.1
// (раздел 3.5 кейса). Источники: встроенный оффлайн-каталог (всегда) и опциональный онлайн-запрос к
// NVD / OSV.dev, при котором наружу уходит СТРОГО пара (product, version) — никаких URL, IP, доменов и путей стендов.
package cve

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Version — разобранный номер версии: числовые компоненты, суффикс «pN» (OpenSSH portable) и признак пре-релиза.
type Version struct {
	Nums []int
	P    int  // суффикс pN (OpenSSH 9.2p1 -> P=1)
	Pre  bool // alpha/beta/rc/milestone: меньше релиза
	Raw  string
}

var (
	verRe = regexp.MustCompile("^v?(\\d+(?:\\.\\d+)*)(.*)$")
	pRe   = regexp.MustCompile("(?i)^p(\\d+)")
	preRe = regexp.MustCompile("(?i)^[.~_-]?(?:(?:alpha|beta|rc|pre|dev)(?:\\d|[.-]|$)|m\\d)")
)

// ParseVersion разбирает версию. Требуется не менее двух числовых компонентов (major.minor):
// «nginx/1» или «unknown» версией не считаются — по ним выводы о CVE не делаются.
func ParseVersion(s string) (Version, bool) {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "", "unknown", "n/a", "na", "-", "none", "неизвестна":
		return Version{}, false
	}
	m := verRe.FindStringSubmatch(s)
	if m == nil {
		return Version{}, false
	}
	parts := strings.Split(m[1], ".")
	if len(parts) < 2 {
		return Version{}, false
	}
	v := Version{Raw: s}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 1<<30 {
			return Version{}, false
		}
		v.Nums = append(v.Nums, n)
	}
	rest := m[2]
	if pm := pRe.FindStringSubmatch(rest); pm != nil {
		v.P, _ = strconv.Atoi(pm[1])
	} else if preRe.MatchString(rest) {
		v.Pre = true
	}
	return v, true
}

// Compare возвращает -1, 0, 1. Недостающие числовые компоненты считаются нулями; пре-релиз < релиз; затем сравнивается pN.
func Compare(a, b Version) int {
	n := len(a.Nums)
	if len(b.Nums) > n {
		n = len(b.Nums)
	}
	for i := 0; i < n; i++ {
		var x, y int
		if i < len(a.Nums) {
			x = a.Nums[i]
		}
		if i < len(b.Nums) {
			y = b.Nums[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	if a.Pre != b.Pre {
		if a.Pre {
			return -1
		}
		return 1
	}
	switch {
	case a.P < b.P:
		return -1
	case a.P > b.P:
		return 1
	}
	return 0
}

// String — каноничная запись (для ключей кэша/дедупликации): числа через точку и суффикс pN.
func (v Version) String() string {
	parts := make([]string, len(v.Nums))
	for i, n := range v.Nums {
		parts[i] = strconv.Itoa(n)
	}
	s := strings.Join(parts, ".")
	if v.P > 0 {
		s += "p" + strconv.Itoa(v.P)
	}
	if v.Pre {
		s += "-pre"
	}
	return s
}

// Constraint — одно условие вида «>=1.2.3».
type Constraint struct {
	Op string
	V  Version
}

// ParseRange разбирает диапазон: условия через пробел объединяются по И, например ">=1.9.5 <1.16.1".
func ParseRange(spec string) ([]Constraint, error) {
	var out []Constraint
	for _, f := range strings.Fields(spec) {
		op := ""
		for _, o := range []string{">=", "<=", ">", "<", "="} {
			if strings.HasPrefix(f, o) {
				op = o
				break
			}
		}
		if op == "" {
			return nil, fmt.Errorf("нет оператора в %q", f)
		}
		v, ok := ParseVersion(strings.TrimPrefix(f, op))
		if !ok {
			return nil, fmt.Errorf("неверная версия в %q", f)
		}
		out = append(out, Constraint{Op: op, V: v})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("пустой диапазон")
	}
	return out, nil
}

// InRange сообщает, что версия удовлетворяет всем условиям диапазона.
func InRange(v Version, cs []Constraint) bool {
	for _, c := range cs {
		r := Compare(v, c.V)
		ok := false
		switch c.Op {
		case ">=":
			ok = r >= 0
		case "<=":
			ok = r <= 0
		case ">":
			ok = r > 0
		case "<":
			ok = r < 0
		case "=":
			ok = r == 0
		}
		if !ok {
			return false
		}
	}
	return true
}

// MatchAny: версия попадает хотя бы в один из диапазонов (ИЛИ между диапазонами). Возвращает сработавший диапазон.
func MatchAny(v Version, ranges []string) (string, bool) {
	for _, r := range ranges {
		cs, err := ParseRange(r)
		if err != nil {
			continue
		}
		if InRange(v, cs) {
			return r, true
		}
	}
	return "", false
}
