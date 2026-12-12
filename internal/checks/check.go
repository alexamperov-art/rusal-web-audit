// Package checks содержит интерфейс модулей проверок и реестр.
package checks

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"sync"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/ratelimit"
)

// Config — параметры, передаваемые каждому модулю.
type Config struct {
	Timeout   time.Duration      // таймаут одного сетевого запроса
	Limiter   *ratelimit.Limiter // общий лимитер цели; модуль обязан вызывать Wait перед КАЖДЫМ запросом
	UserAgent string
	// RootCAs — доверенные корни для TLS-соединений сканера (системные + -ca-file). nil — системное хранилище.
	RootCAs *x509.CertPool
	// CAFile — путь к PEM-файлу дополнительного CA (только для сведений; пул уже в RootCAs).
	CAFile string
}

// Wait — удобная обёртка над лимитером (nil-безопасная).
func (c Config) Wait(ctx context.Context) error {
	if c.Limiter == nil {
		return ctx.Err()
	}
	return c.Limiter.Wait(ctx)
}

// Check — контракт модуля проверки. Модуль НЕ должен эксплуатировать уязвимости, подбирать пароли
// или создавать нагрузку; все сетевые обращения — только в пределах target.AllowedPorts.
type Check interface {
	Name() string
	Run(ctx context.Context, target model.Target, cfg Config) model.CheckResult
}

// Registry — реестр модулей (порядок регистрации сохраняется).
type Registry struct {
	mu     sync.RWMutex
	byName map[string]Check
	order  []string
}

// NewRegistry создаёт пустой реестр.
func NewRegistry() *Registry { return &Registry{byName: map[string]Check{}} }

// Register добавляет модуль; дубликат имени — ошибка.
func (r *Registry) Register(c Check) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := c.Name()
	if n == "" {
		return fmt.Errorf("у модуля пустое имя")
	}
	if _, ok := r.byName[n]; ok {
		return fmt.Errorf("модуль %q уже зарегистрирован", n)
	}
	r.byName[n] = c
	r.order = append(r.order, n)
	return nil
}

// MustRegister — Register с паникой при ошибке (для init-кода).
func (r *Registry) MustRegister(c Check) {
	if err := r.Register(c); err != nil {
		panic(err)
	}
}

// Names возвращает имена модулей в порядке регистрации.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.order...)
}

// All возвращает модули в порядке регистрации.
func (r *Registry) All() []Check {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Check, 0, len(r.order))
	for _, n := range r.order {
		out = append(out, r.byName[n])
	}
	return out
}

// Get возвращает модуль по имени.
func (r *Registry) Get(name string) (Check, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.byName[name]
	return c, ok
}

// Subset возвращает новый реестр только с указанными модулями (порядок — как в исходном реестре).
// Пустой список — копия всего реестра; неизвестное имя — ошибка (область проверки не расширяется молча).
func (r *Registry) Subset(names []string) (*Registry, error) {
	want := map[string]bool{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if _, ok := r.Get(n); !ok {
			return nil, fmt.Errorf("неизвестный модуль %q (доступны: %s)", n, strings.Join(r.Names(), ", "))
		}
		want[n] = true
	}
	out := NewRegistry()
	for _, c := range r.All() {
		if len(want) == 0 || want[c.Name()] {
			out.MustRegister(c)
		}
	}
	return out, nil
}

// DefaultRegistry — реестр со всеми реализованными модулями.
// Новые модули (auth, paths, cve) регистрируются здесь.
func DefaultRegistry() *Registry {
	r := NewRegistry()
	r.MustRegister(HTTPBaseline{})
	r.MustRegister(TCPBanner{})
	r.MustRegister(TLSAudit{})
	r.MustRegister(HTTPSecurity{})
	r.MustRegister(AuthAudit{})
	r.MustRegister(ExposureAudit{})
	r.MustRegister(TemplateAudit{})
	return r
}

// Replace заменяет модуль с тем же именем (или добавляет, если его нет) — например, template_audit
// с пользовательскими шаблонами из -templates-dir.
func (r *Registry) Replace(c Check) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := c.Name()
	if _, ok := r.byName[n]; !ok {
		r.order = append(r.order, n)
	}
	r.byName[n] = c
}
