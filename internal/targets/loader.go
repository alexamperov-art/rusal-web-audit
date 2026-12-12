// Package targets загружает список проверяемых URL из файла (.txt или .csv).
package targets

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/scope"
)

// LoadError — ошибка по конкретной строке файла (не прерывает загрузку остальных).
type LoadError struct {
	Line  int    `json:"line"`
	Value string `json:"value"`
	Err   string `json:"error"`
}

func (e LoadError) String() string {
	return fmt.Sprintf("строка %d (%q): %s", e.Line, e.Value, e.Err)
}

// LoadFromFile читает цели из .txt (один URL на строку, пустые строки и #-комментарии игнорируются)
// или .csv (колонка "url" либо первая колонка; опциональные колонки портов: ports, http_port, https_port, extra_port). Дубликаты по нормализованному URL удаляются.
// Битые строки возвращаются в []LoadError; error возвращается только если файл нечитаем или формат неизвестен.
func LoadFromFile(path string, pf model.PortFilter) ([]model.Target, []LoadError, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("не удалось открыть файл целей: %w", err)
	}
	defer f.Close()
	return LoadFromReader(f, path, pf)
}

// LoadFromReader — то же, что LoadFromFile, но читает из r; формат (.txt/.csv) определяется по расширению name
// (имя используется только для выбора формата). Используется Web UI для загруженных файлов и текстового поля.
func LoadFromReader(r io.Reader, name string, pf model.PortFilter) ([]model.Target, []LoadError, error) {
	var (
		items    []item
		loadErrs []LoadError
		err      error
	)
	switch ext := strings.ToLower(filepath.Ext(name)); ext {
	case ".txt":
		items, err = readTXT(r)
	case ".csv":
		items, loadErrs, err = readCSV(r)
	default:
		return nil, nil, fmt.Errorf("неподдерживаемый формат файла %q (нужен .txt или .csv)", ext)
	}
	if err != nil {
		return nil, loadErrs, fmt.Errorf("ошибка чтения файла целей: %w", err)
	}

	seen := map[string]bool{}
	var out []model.Target
	for _, it := range items {
		t, perr := scope.ParseTarget(it.value, pf)
		if perr != nil {
			loadErrs = append(loadErrs, LoadError{Line: it.line, Value: it.value, Err: perr.Error()})
			continue
		}
		t = applyRowPorts(t, it, pf)
		if seen[t.NormalizedURL] {
			continue
		}
		seen[t.NormalizedURL] = true
		out = append(out, t)
	}
	return out, loadErrs, nil
}

type item struct {
	line      int
	value     string
	ports     []int // персональные порты строки CSV (nil — не заданы)
	httpsPort int   // колонка https_port (0 — не задана)
	hasPorts  bool
}

func readTXT(r io.Reader) ([]item, error) {
	var items []item
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		items = append(items, item{line: n, value: line})
	}
	return items, sc.Err()
}

// portCols — распознанные колонки портов в заголовке CSV (-1 — колонки нет).
type portCols struct {
	ports, http, https, extra int
}

func (c portCols) any() bool { return c.ports >= 0 || c.http >= 0 || c.https >= 0 || c.extra >= 0 }

func readCSV(r io.Reader) ([]item, []LoadError, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.Comment = '#'
	cr.TrimLeadingSpace = true

	var items []item
	var errs []LoadError
	col := 0
	pc := portCols{-1, -1, -1, -1}
	first := true
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				errs = append(errs, LoadError{Line: pe.Line, Value: "", Err: pe.Error()})
				continue
			}
			return items, errs, err
		}
		line, _ := cr.FieldPos(0)
		if len(rec) > 0 {
			rec[0] = strings.TrimPrefix(rec[0], "\ufeff")
		}
		if first {
			first = false
			isHeader := false
			for i, c := range rec {
				if strings.EqualFold(strings.TrimSpace(c), "url") {
					col, isHeader = i, true
					break
				}
			}
			if isHeader {
				// Опциональные колонки портов распознаются только при наличии заголовка (регистр не важен).
				for i, c := range rec {
					switch strings.ToLower(strings.TrimSpace(c)) {
					case "ports":
						pc.ports = i
					case "http_port":
						pc.http = i
					case "https_port":
						pc.https = i
					case "extra_port", "extra_ports":
						pc.extra = i
					}
				}
				continue
			}
		}
		if col >= len(rec) {
			errs = append(errs, LoadError{Line: line, Value: strings.Join(rec, ","), Err: "в строке нет колонки url"})
			continue
		}
		v := strings.TrimSpace(rec[col])
		if v == "" {
			continue
		}
		it := item{line: line, value: v}
		if pc.any() {
			ports, httpsPort, perr := rowPorts(rec, pc)
			if perr != nil {
				errs = append(errs, LoadError{Line: line, Value: v, Err: perr.Error()})
				continue
			}
			it.ports, it.httpsPort, it.hasPorts = ports, httpsPort, len(ports) > 0
		}
		items = append(items, it)
	}
	return items, errs, nil
}

func cell(rec []string, i int) string {
	if i < 0 || i >= len(rec) {
		return ""
	}
	return strings.TrimSpace(rec[i])
}

// splitPorts делит список портов по запятой, точке с запятой и пробельным символам.
func splitPorts(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '|'
	})
}

// rowPorts собирает персональные порты строки CSV. Пустые ячейки означают «порты не заданы».
func rowPorts(rec []string, pc portCols) ([]int, int, error) {
	var ports []int
	add := func(tok, colName string) error {
		n, err := strconv.Atoi(strings.TrimSpace(tok))
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("колонка %s: недопустимый порт %q (нужно целое 1..65535)", colName, tok)
		}
		ports = append(ports, n)
		return nil
	}
	for _, c := range []struct {
		idx  int
		name string
	}{{pc.ports, "ports"}, {pc.http, "http_port"}, {pc.extra, "extra_port"}} {
		for _, tok := range splitPorts(cell(rec, c.idx)) {
			if err := add(tok, c.name); err != nil {
				return nil, 0, err
			}
		}
	}
	httpsPort := 0
	if v := cell(rec, pc.https); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			return nil, 0, fmt.Errorf("колонка https_port: недопустимый порт %q (нужно целое 1..65535)", v)
		}
		httpsPort = n
		ports = append(ports, n)
	}
	return ports, httpsPort, nil
}

// applyRowPorts применяет персональные порты строки CSV к цели.
//
// Правила scope (порты никогда не расширяются за пределы явно заданного -ports):
//   - глобальный -ports НЕ задан (режим url_only): AllowedPorts = порт из URL + персональные порты строки;
//   - глобальный -ports задан (режим custom): AllowedPorts = порт из URL + (персональные порты ∩ -ports);
//     если у строки персональных портов нет — действует -ports как раньше.
//
// Результат дедуплицирован и отсортирован. HTTPSPort сохраняется, только если этот порт разрешён.
func applyRowPorts(t model.Target, it item, pf model.PortFilter) model.Target {
	if !it.hasPorts {
		return t
	}
	set := map[int]bool{t.TargetPort: true}
	allowedGlobal := map[int]bool{}
	if pf.Mode == model.PortModeCustom {
		for _, p := range pf.Ports {
			allowedGlobal[p] = true
		}
	}
	for _, p := range it.ports {
		if pf.Mode == model.PortModeCustom && !allowedGlobal[p] {
			continue
		}
		set[p] = true
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	t.AllowedPorts = out
	if it.httpsPort > 0 && set[it.httpsPort] {
		t.HTTPSPort = it.httpsPort
	}
	return t
}
