package checks

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/ratelimit"
)

func writeCAPEM(t *testing.T, cas ...*testCA) string {
	t.Helper()
	var b []byte
	for _, ca := range cas {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})...)
	}
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadCAPool(t *testing.T) {
	ca := newTestCA(t)
	pool, n, err := LoadCAPool(writeCAPEM(t, ca))
	if err != nil || n != 1 || pool == nil {
		t.Fatalf("валидный PEM: n=%d err=%v", n, err)
	}
	// два сертификата в одном файле
	if _, n, err := LoadCAPool(writeCAPEM(t, ca, newTestCA(t))); err != nil || n != 2 {
		t.Errorf("два CA: n=%d err=%v", n, err)
	}
	dir := t.TempDir()
	bad := map[string]string{
		"empty.pem":   "",
		"text.pem":    "это не сертификат",
		"garbage.pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
	}
	for name, content := range bad {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, []byte(content), 0o600)
		if _, _, err := LoadCAPool(p); err == nil {
			t.Errorf("%s: ожидалась ошибка", name)
		}
	}
	if _, _, err := LoadCAPool(filepath.Join(dir, "missing.pem")); err == nil {
		t.Error("отсутствующий файл: ожидалась ошибка")
	}
}

func trustFinding(res model.CheckResult) *model.Finding {
	return findTitle(res, "не доверенный")
}

func TestCAFileTrustedLeafNoFalseUntrustedFinding(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, nil) // системное хранилище не содержит тестовый CA: имитируем «чужой» корень
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{issueCert(t, certOpts{ips: loopback, ca: ca})}})
	tg := mustTarget(t, srv.URL)

	// без -ca-file: сертификат недоверенный
	res := TLSAudit{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second})
	if trustFinding(res) == nil {
		t.Fatalf("без -ca-file ожидалась находка о недоверенном сертификате; есть: %s", titles(res.Findings))
	}

	pool, _, err := LoadCAPool(writeCAPEM(t, ca))
	if err != nil {
		t.Fatal(err)
	}
	res = TLSAudit{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second, RootCAs: pool})
	if f := trustFinding(res); f != nil {
		t.Errorf("с -ca-file ложная находка о доверии: %s", f.Title)
	}
	if len(res.Findings) != 0 {
		t.Errorf("с -ca-file у корректного сертификата не должно быть находок: %s", titles(res.Findings))
	}
}

func TestCAFileStillDetectsRealDefects(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, nil)
	pool, _, err := LoadCAPool(writeCAPEM(t, ca))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Timeout: 3 * time.Second, RootCAs: pool}

	// просроченный сертификат от доверенного CA
	exp := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{issueCert(t, certOpts{
		ips: loopback, ca: ca, nb: time.Now().Add(-48 * time.Hour), na: time.Now().Add(-24 * time.Hour)})}})
	res := TLSAudit{}.Run(context.Background(), mustTarget(t, exp.URL), cfg)
	if findTitle(res, "просрочен") == nil {
		t.Errorf("просроченный сертификат не найден: %s", titles(res.Findings))
	}
	if trustFinding(res) != nil {
		t.Errorf("просроченный, но доверенный сертификат не должен считаться недоверенным: %s", titles(res.Findings))
	}

	// несовпадение имени
	mm := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{issueCert(t, certOpts{dns: []string{"other.example.test"}, ca: ca})}})
	res = TLSAudit{}.Run(context.Background(), mustTarget(t, mm.URL), cfg)
	if findTitle(res, "Имя хоста не соответствует") == nil {
		t.Errorf("несовпадение имени не найдено: %s", titles(res.Findings))
	}

	// сертификат от ДРУГОГО CA при заданном -ca-file остаётся недоверенным
	other := newTestCA(t)
	ou := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{issueCert(t, certOpts{ips: loopback, ca: other})}})
	res = TLSAudit{}.Run(context.Background(), mustTarget(t, ou.URL), cfg)
	if trustFinding(res) == nil {
		t.Errorf("сертификат чужого CA должен быть недоверенным: %s", titles(res.Findings))
	}
}

func TestCAFileUsedByHTTPClients(t *testing.T) {
	ca := newTestCA(t)
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{issueCert(t, certOpts{ips: loopback, ca: ca})}})
	tg := mustTarget(t, srv.URL)
	pool, _, err := LoadCAPool(writeCAPEM(t, ca))
	if err != nil {
		t.Fatal(err)
	}
	// http_baseline: без CA — повтор без проверки сертификата (partial), с CA — обычная проверка проходит
	res := HTTPBaseline{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second})
	if !strings.Contains(res.Limitation, "сертификат не прошёл проверку") {
		t.Errorf("без CA ожидался fallback: %q", res.Limitation)
	}
	res = HTTPBaseline{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second, RootCAs: pool})
	if strings.Contains(res.Limitation, "сертификат не прошёл проверку") {
		t.Errorf("с CA сертификат должен пройти проверку: %q", res.Limitation)
	}
	// auth_audit через scopedFetcher
	res = AuthAudit{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second, RootCAs: pool})
	if res.Status == model.CheckError {
		t.Errorf("auth_audit с CA: %s", res.Error)
	}
}

// ---- 429 ----

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC)
	if d, ok := parseRetryAfter("5", now); !ok || d != 5*time.Second {
		t.Errorf("секунды: %v %v", d, ok)
	}
	if d, ok := parseRetryAfter(now.Add(7*time.Second).Format(http.TimeFormat), now); !ok || d < 6*time.Second || d > 7*time.Second {
		t.Errorf("HTTP-date: %v %v", d, ok)
	}
	if d, ok := parseRetryAfter(now.Add(-time.Hour).Format(http.TimeFormat), now); !ok || d != 0 {
		t.Errorf("прошедшая дата: %v %v", d, ok)
	}
	for _, v := range []string{"", "abc", "-3"} {
		if _, ok := parseRetryAfter(v, now); ok {
			t.Errorf("%q не должен распознаваться", v)
		}
	}
}

type hit struct {
	at   time.Time
	path string
}

func Test429BackoffReducesRateAndHonorsRetryAfter(t *testing.T) {
	var mu sync.Mutex
	var hits []hit
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, hit{time.Now(), r.URL.Path})
		n++
		first := n == 1
		mu.Unlock()
		if first {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	lim := ratelimit.New(2)
	tg := mustTarget(t, srv.URL)
	res := ExposureAudit{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second, Limiter: lim})
	mu.Lock()
	defer mu.Unlock()
	if len(hits) < 2 {
		t.Fatalf("мало запросов: %d", len(hits))
	}
	if gap := hits[1].at.Sub(hits[0].at); gap < 950*time.Millisecond {
		t.Errorf("после 429 с Retry-After: 1 пауза %.2fs < 1s", gap.Seconds())
	}
	if lim.BackoffEvents() == 0 {
		t.Error("backoff не сработал")
	}
	if got := lim.CurrentRPS(); got != 1.0 {
		t.Errorf("скорость после одного 429 = %v, ожидалось 1.0", got)
	}
	if !strings.Contains(res.Limitation, "429") || !strings.Contains(res.Limitation, "backoff") {
		t.Errorf("нет Limitation о backoff: %q (status %s)", res.Limitation, res.Status)
	}
	if res.Status != model.CheckPartial {
		t.Errorf("статус %s, ожидался partial", res.Status)
	}
}

func Test429BackoffHTTPBaselineAndOthers(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func(ctx context.Context, tg model.Target, cfg Config) model.CheckResult
	}{
		{"http_baseline", HTTPBaseline{}.Run},
		{"http_security", HTTPSecurity{}.Run},
		{"auth_audit", AuthAudit{}.Run},
		{"tls_audit", TLSAudit{}.Run},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		lim := ratelimit.New(2)
		res := c.run(context.Background(), mustTarget(t, srv.URL), Config{Timeout: 3 * time.Second, Limiter: lim})
		srv.Close()
		if lim.BackoffEvents() == 0 || lim.CurrentRPS() >= 2 {
			t.Errorf("%s: backoff не сработал (events=%d rps=%v)", c.name, lim.BackoffEvents(), lim.CurrentRPS())
		}
		if !strings.Contains(res.Limitation, "429") {
			t.Errorf("%s: нет Limitation о 429: %q", c.name, res.Limitation)
		}
	}
}

func TestNo429NoBackoff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	lim := ratelimit.New(2)
	res := HTTPBaseline{}.Run(context.Background(), mustTarget(t, srv.URL), Config{Timeout: 3 * time.Second, Limiter: lim})
	if lim.BackoffEvents() != 0 || lim.CurrentRPS() != 2 || strings.Contains(res.Limitation, "429") {
		t.Errorf("без 429 backoff не нужен: events=%d rps=%v lim=%q", lim.BackoffEvents(), lim.CurrentRPS(), res.Limitation)
	}
}
