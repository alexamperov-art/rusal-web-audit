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
	// Given — сколько числовых компонентов реально указано (1.20 → 2). Недостающие компоненты НЕ считаются
	// известными нулями: «1.20» — это ветка 1.20.x, а не точная версия 1.20.0 (см. MatchBranch).
	Given int
}

var (
	verRe = regexp.MustCompile("^v?(\\d+(?:\\.\\d+)*)(.*)$")
	pRe   = regexp.MustCompile("(?i)^p(\\d+)")
	preRe = regexp.MustCompile("(?i)^[.~_-]?(?:(?:alpha|beta|rc|pre|dev|preview)(?:\\d|[.-]|$)|[mabc]\\d)")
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
	v := Version{Raw: s, Given: len(parts)}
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

// BranchMatch — результат сопоставления версии (возможно, неполной) с диапазонами.
type BranchMatch int

const (
	BranchNone      BranchMatch = iota // ни одна версия ветки не затронута
	BranchAll                          // затронута вся ветка (или точная версия попадает в диапазон)
	BranchAmbiguous                    // граница диапазона внутри ветки: часть версий ветки затронута, часть нет
)

// expectedParts — сколько числовых компонентов составляет точную версию продукта.
func expectedParts(product string, v Version) int {
	switch product {
	case "openssh", "iis", "asp.net_mvc", "django":
		return 2 // OpenSSH 9.2p1, IIS 10.0, Django 4.2 — двухкомпонентные номера выпусков
	case "jenkins", "squid", "wordpress":
		return 2 // Jenkins weekly 2.441 (LTS 2.426.3), Squid 5.7, WordPress 6.2 (= выпуск 6.2.0)
	case "postgresql":
		if len(v.Nums) > 0 && v.Nums[0] >= 10 {
			return 2 // PostgreSQL 10+ — major.minor
		}
	}
	return 3
}

// Precise сообщает, что версия указана с точностью, достаточной для продукта.
func Precise(product string, v Version) bool {
	g := v.Given
	if g == 0 {
		g = len(v.Nums)
	}
	return g >= expectedParts(product, v)
}

const branchTop = 1 << 29

// MatchBranch сопоставляет версию с диапазонами (ИЛИ между строками). Для точной версии — обычная проверка.
// Для неполной версии (например, «1.20» у nginx) рассматривается вся ветка 1.20.x: вывод «затронута»
// делается, только если диапазон покрывает ВСЮ ветку; если граница диапазона попадает внутрь ветки
// (1.20 против <1.20.1), результат BranchAmbiguous — вывод не делается.
func MatchBranch(product string, v Version, ranges []string) (BranchMatch, string) {
	if Precise(product, v) {
		if r, ok := MatchAny(v, ranges); ok {
			return BranchAll, r
		}
		return BranchNone, ""
	}
	need := expectedParts(product, v)
	lo := Version{Nums: append([]int(nil), v.Nums...)}
	hi := Version{Nums: append([]int(nil), v.Nums...), P: branchTop}
	for len(lo.Nums) < need {
		lo.Nums = append(lo.Nums, 0)
		hi.Nums = append(hi.Nums, branchTop)
	}
	inBranch := func(x Version) bool { return Compare(x, lo) >= 0 && Compare(x, hi) <= 0 }
	ambiguous, ambRange := false, ""
	for _, r := range ranges {
		cs, err := ParseRange(r)
		if err != nil {
			continue
		}
		if InRange(lo, cs) && InRange(hi, cs) {
			return BranchAll, r // диапазон — интервал: оба конца ветки внутри → вся ветка внутри
		}
		pts := []Version{lo, hi}
		for _, c := range cs {
			if inBranch(c.V) {
				eps := Version{Nums: append(append([]int(nil), c.V.Nums...), 1), P: c.V.P}
				pts = append(pts, c.V, eps)
			}
		}
		for _, p := range pts {
			if InRange(p, cs) {
				if !ambiguous {
					ambiguous, ambRange = true, r
				}
				break
			}
		}
	}
	if ambiguous {
		return BranchAmbiguous, ambRange
	}
	return BranchNone, ""
}
