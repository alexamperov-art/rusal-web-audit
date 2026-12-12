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
// или .csv (колонка "url" либо первая колонка). Дубликаты по нормализованному URL удаляются.
// Битые строки возвращаются в []LoadError; error возвращается только если файл нечитаем или формат неизвестен.
func LoadFromFile(path string, pf model.PortFilter) ([]model.Target, []LoadError, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("не удалось открыть файл целей: %w", err)
	}
	defer f.Close()

	var items []item
	var loadErrs []LoadError
	switch ext := strings.ToLower(filepath.Ext(path)); ext {
	case ".txt":
		items, err = readTXT(f)
	case ".csv":
		items, loadErrs, err = readCSV(f)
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
		if seen[t.NormalizedURL] {
			continue
		}
		seen[t.NormalizedURL] = true
		out = append(out, t)
	}
	return out, loadErrs, nil
}

type item struct {
	line  int
	value string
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

func readCSV(r io.Reader) ([]item, []LoadError, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.Comment = '#'
	cr.TrimLeadingSpace = true

	var items []item
	var errs []LoadError
	col := 0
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
		items = append(items, item{line: line, value: v})
	}
	return items, errs, nil
}
