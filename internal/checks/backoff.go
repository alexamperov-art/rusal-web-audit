package checks

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/ratelimit"
)

// backoffTracker копит факты срабатывания адаптивного снижения скорости при HTTP 429
// в рамках одного запуска модуля, чтобы записать их в Limitation.
type backoffTracker struct {
	mu    sync.Mutex
	notes []string
}

// note429 обрабатывает ответ: при статусе 429 снижает скорость лимитера хоста и выдерживает Retry-After.
// Возвращает true, если ответ был 429.
func (b *backoffTracker) note429(cfg Config, resp *http.Response) bool {
	if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		return false
	}
	ra, hasRA := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
	info := cfg.Limiter.Backoff(ra)
	var sb strings.Builder
	sb.WriteString("получен HTTP 429 Too Many Requests")
	if cfg.Limiter != nil && info.OldRPS > 0 {
		fmt.Fprintf(&sb, ": частота запросов к хосту снижена с %.2f до %.2f req/s", info.OldRPS, info.NewRPS)
	}
	switch {
	case info.Pause > 0 && info.Capped:
		fmt.Fprintf(&sb, "; сервер просил паузу %s (Retry-After), что превышает допустимый предел %s: пауза не сокращается, дальнейшие запросы к хосту не выполняются, результаты неполные", info.RetryAfter.Round(time.Second), ratelimit.MaxRetryAfter)
	case info.Pause > 0:
		fmt.Fprintf(&sb, "; выдержана пауза %s по Retry-After", info.Pause)
	case hasRA:
		sb.WriteString("; Retry-After = 0")
	default:
		sb.WriteString("; заголовок Retry-After отсутствует или не распознан")
	}
	sb.WriteString(" (адаптивный rate-limit backoff)")
	b.mu.Lock()
	b.notes = append(b.notes, sb.String())
	b.mu.Unlock()
	return true
}

// apply дописывает накопленные заметки в Limitation и переводит модуль в partial (если он был ok).
func (b *backoffTracker) apply(res *model.CheckResult) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.notes) == 0 {
		return
	}
	seen := map[string]bool{}
	var uniq []string
	for _, n := range b.notes {
		if !seen[n] {
			seen[n] = true
			uniq = append(uniq, n)
		}
	}
	msg := strings.Join(uniq, "; ")
	if len(b.notes) > len(uniq) {
		msg += fmt.Sprintf(" (всего ответов 429: %d)", len(b.notes))
	}
	res.Limitation = joinLim(res.Limitation, msg)
	if res.Status == model.CheckOK {
		res.Status = model.CheckPartial
	}
}

// pausedOut: ошибка ожидания лимитера из-за паузы Retry-After сервера — это ограничение проверки, а не недоступность цели.
func pausedOut(res *model.CheckResult, err error) bool {
	if !errors.Is(err, ratelimit.ErrRetryAfterExceeded) {
		return false
	}
	res.Status = model.CheckPartial
	res.Limitation = joinLim(res.Limitation, "запрос не выполнен: "+err.Error()+"; результаты модуля неполные, вывод об отсутствии проблем не делается")
	return true
}

// parseRetryAfter разбирает Retry-After: число секунд или HTTP-date. ok=false — заголовка нет или он не распознан.
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs < 0 {
			return 0, false
		}
		if secs > int64(ratelimit.MaxRetryAfter/time.Second)*1000 {
			secs = int64(ratelimit.MaxRetryAfter/time.Second) * 1000 // защита от переполнения; дальше всё равно действует потолок
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}
