package cve

import (
	"fmt"
	"math"
	"strings"

	"rusal-web-audit/internal/model"
)

// SeverityFromCVSS — шкала критичности по CVSS v3.1: >=9.0 critical, 7.0–8.9 high, 4.0–6.9 medium, 0.1–3.9 low.
// UnscoredSeverity — условная критичность реальной CVE, у которой нет опубликованной оценки CVSS v3.1: «Средняя»
// (консервативно: известная CVE при совпавшей версии, но без данных о воздействии и сложности эксплуатации).
// Числовой CVSS для таких находок не указывается; в SeverityRationale и Evidence прямо сказано, что оценка условная.
const UnscoredSeverity = model.SeverityMedium

func SeverityFromCVSS(score float64) model.Severity {
	switch {
	case score >= 9.0:
		return model.SeverityCritical
	case score >= 7.0:
		return model.SeverityHigh
	case score >= 4.0:
		return model.SeverityMedium
	case score > 0:
		return model.SeverityLow
	}
	return model.SeverityInfo
}

func roundUp1(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000.0
	}
	return float64(i/10000+1) / 10.0
}

// cvss31Metrics — допустимые метрики и значения CVSS v3.1 (FIRST, раздел 6): базовые обязательны,
// временные/контекстные допускаются, но на базовую оценку не влияют. Значения в формате ",A,B,".
var cvss31Metrics = map[string]string{
	"AV": ",N,A,L,P,", "AC": ",L,H,", "PR": ",N,L,H,", "UI": ",N,R,", "S": ",U,C,", "C": ",H,L,N,", "I": ",H,L,N,", "A": ",H,L,N,",
	"E": ",X,H,F,P,U,", "RL": ",X,U,W,T,O,", "RC": ",X,C,R,U,",
	"CR": ",X,H,M,L,", "IR": ",X,H,M,L,", "AR": ",X,H,M,L,",
	"MAV": ",X,N,A,L,P,", "MAC": ",X,L,H,", "MPR": ",X,N,L,H,", "MUI": ",X,N,R,", "MS": ",X,U,C,",
	"MC": ",X,H,L,N,", "MI": ",X,H,L,N,", "MA": ",X,H,L,N,",
}

// BaseScore вычисляет базовую оценку CVSS v3.1 по вектору (спецификация FIRST CVSS v3.1, раздел 7.1).
// Используется для проверки встроенного каталога и для разбора векторов из OSV.
func BaseScore(vector string) (float64, error) {
	parts := strings.Split(vector, "/")
	if len(parts) < 9 || parts[0] != "CVSS:3.1" {
		return 0, fmt.Errorf("не вектор CVSS:3.1: %q", vector)
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok || k == "" || v == "" {
			return 0, fmt.Errorf("неверная метрика %q", p)
		}
		allowed, known := cvss31Metrics[k]
		if !known {
			return 0, fmt.Errorf("неизвестная метрика %q в векторе CVSS v3.1", k)
		}
		if !strings.Contains(allowed, ","+v+",") {
			return 0, fmt.Errorf("недопустимое значение %s:%s в векторе CVSS v3.1", k, v)
		}
		if _, dup := m[k]; dup {
			return 0, fmt.Errorf("повторяющаяся метрика %q в векторе CVSS v3.1", k)
		}
		m[k] = v
	}
	for _, k := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		if _, ok := m[k]; !ok {
			return 0, fmt.Errorf("в векторе CVSS v3.1 нет обязательной базовой метрики %s", k)
		}
	}
	pick := func(key string, table map[string]float64) (float64, error) {
		v, ok := table[m[key]]
		if !ok {
			return 0, fmt.Errorf("метрика %s=%q недопустима", key, m[key])
		}
		return v, nil
	}
	scope := m["S"]
	if scope != "U" && scope != "C" {
		return 0, fmt.Errorf("метрика S=%q недопустима", scope)
	}
	av, err := pick("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	if err != nil {
		return 0, err
	}
	ac, err := pick("AC", map[string]float64{"L": 0.77, "H": 0.44})
	if err != nil {
		return 0, err
	}
	prTable := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if scope == "C" {
		prTable = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, err := pick("PR", prTable)
	if err != nil {
		return 0, err
	}
	ui, err := pick("UI", map[string]float64{"N": 0.85, "R": 0.62})
	if err != nil {
		return 0, err
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, err := pick("C", cia)
	if err != nil {
		return 0, err
	}
	i, err := pick("I", cia)
	if err != nil {
		return 0, err
	}
	a, err := pick("A", cia)
	if err != nil {
		return 0, err
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	expl := 8.22 * av * ac * pr * ui
	if impact <= 0 {
		return 0, nil
	}
	if scope == "U" {
		return roundUp1(math.Min(impact+expl, 10)), nil
	}
	return roundUp1(math.Min(1.08*(impact+expl), 10)), nil
}
