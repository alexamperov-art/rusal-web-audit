# HANDOFF: руководство для разработчика

Документ описывает устройство проекта, контракты между пакетами и правила изменения кода. Язык проекта: Go, только стандартная библиотека. Сообщения сканера и отчёты на русском языке.

## 0. Задача

Сканер для кейса «РУСАЛ-веб-аудит» (Академия ИТ, Красноярск, 12–13.12.2026). Принимает URL или файл со списком URL, проверяет порты, службы, HTTP, TLS, служебные файлы и версии, пишет отчёт на каждую цель и сводный отчёт. Описание для пользователя в README.md, схема и правила находок в docs/ARCHITECTURE.md.

## 1. Правила работы сканера

1. Без атак: нет эксплуатации, подбора паролей, обхода аутентификации и нагрузки. Только GET, HEAD, OPTIONS, один TRACE и TLS-рукопожатия.
2. Область проверки строго ограничена: порт из URL, порты из CSV и флага `-ports`. Редиректы на другие хосты, порты и пути вне префикса цели не выполняются.
3. Не больше 2 запросов в секунду на хост.
4. Облачные LLM и их API не используются, логика детерминирована.
5. Во внешние источники (NVD, OSV.dev, только с `-cve-online`) уходит пара (продукт, версия) и ничего больше.
6. Находка без свидетельства в ответе не создаётся. Ложная находка хуже пропущенной.

## 2. Требования команды (уже учтены в каркасе)

1. Загрузка URL из файла (`-targets`): `.txt` — по одному URL на строку, пустые строки и `#`-комментарии игнорируются; `.csv` — колонка `url` или первая колонка. Дедупликация по нормализованному URL, битые строки не валят загрузку (возвращаются как `LoadError` и попадают в «Ограничения» сводки).
2. Фильтр портов (`-ports`): пусто = `url_only` (только порт из URL или 80/443); иначе `custom` (`"80,443,8080"`, `"8000-8010,443"`), валидация 1..65535, дедуп, максимум 1000 портов. Результат — `Target.AllowedPorts` (**сетевые модули обязаны сканировать только эти порты**).
3. Сводный отчёт при пакетной загрузке: рядом с отчётами по каждому URL создаются `summary.json`, `summary.md`, `summary.html` (таблица по всем сервисам, разбивка по критичности, топ-приоритеты, ограничения).

## 3. Дерево проекта

```
rusal-web-audit/
├── go.mod                              # module rusal-web-audit, go 1.22, без зависимостей
├── README.md
├── .gitignore                          # bin/, reports/
├── cmd/audit/
│   ├── main.go                         # CLI (флаги, коды возврата, прогресс в stderr)
│   └── main_test.go
├── internal/
│   ├── model/
│   │   ├── model.go                    # все общие типы (контракты)
│   │   └── model_test.go
│   ├── scope/
│   │   ├── scope.go                    # ParsePortFilter, ParseTarget, AllowRedirect (SameHost — только сравнение хоста)
│   │   └── scope_test.go
│   ├── targets/
│   │   ├── loader.go                   # LoadFromFile (.txt/.csv), LoadError
│   │   └── loader_test.go
│   ├── ratelimit/
│   │   ├── limiter.go                  # New(rps), Wait(ctx)
│   │   └── limiter_test.go
│   ├── checks/
│   │   ├── check.go                    # интерфейс Check, Config, Registry, DefaultRegistry
│   │   ├── http_baseline.go            # модуль http_baseline
│   │   ├── http_baseline_test.go
│   │   ├── tcp_banner.go               # модуль tcp_banner: TCP connect, баннеры, TLS/HTTP-зонды
│   │   ├── tcp_banner_parse.go         # разбор баннеров, находки tcp_banner
│   │   ├── tls_audit.go                # модуль tls_audit: сертификат, TLS 1.0/1.1, шифры, HTTP→HTTPS
│   │   ├── http_security.go            # модуль http_security: CSP/Referrer/Permissions, HSTS, cookies, CORS, OPTIONS/TRACE
│   │   ├── http_fetch.go               # scopedFetcher: GET с AllowRedirect, cfg.Wait, TLS-fallback (auth_audit, exposure_audit)
│   │   ├── auth_audit.go               # модуль auth_audit: WWW-Authenticate (Basic/NTLM/Negotiate), формы пароля по HTTP
│   │   ├── exposure_audit.go           # модуль exposure_audit: служебные файлы/интерфейсы внутри префикса, soft-404, debug/stack trace
│   │   ├── tls_audit_test.go, http_security_test.go, step25_test.go, step26_test.go, step31_test.go, step41_test.go
│   │   ├── auth_audit_test.go, exposure_audit_test.go
│   │   └── tcp_banner_test.go
│   ├── web/                            # Шаг 7: Web UI — addr.go, manager.go (RunManager), server.go (API), diff.go (Шаг 8), static/ (go:embed) + server_test.go, diff_test.go, static_test.go
│   ├── cve/                            # стадия cve_lookup: version.go, cvss.go, catalog.go (82 CVE), titles.go (краткие названия), products.go, online.go (NVD/OSV, кэш), analyze.go + тесты
│   ├── orchestrator/
│   │   ├── orchestrator.go             # RunTarget, RunBatch, BuildSummary, DedupSort
│   │   ├── orchestrator_test.go        # интеграционные тесты (httptest)
│   │   ├── step41_test.go              # жёсткий потолок RPS ≤ 2
│   │   └── step6_test.go               # стадия cve_lookup (интеграция)
│   └── report/
│       ├── report.go                   # WriteTarget, WriteSummary, Markdown-рендер
│       ├── report_test.go
│       └── templates/{common,target.html,summary.html}.tmpl   # go:embed, html/template
├── examples/
│   ├── targets.txt
│   ├── targets.csv
│   ├── sample-report/                  # реальный пример вывода (можно удалить)
│   └── sample-report-tcp/              # пример с tcp_banner и -ports
└── docs/
    ├── HANDOFF.md                      # этот файл
    └── PROGRESS.md                     # журнал работ
```

## 4. Контракты (не ломать!)

### 4.1. `internal/model`

```go
type Severity string // "critical" | "high" | "medium" | "low" | "info"; методы Weight() int (5..1), Valid(), Label() (рус.)
type FindingStatus string // "confirmed" | "potential" | "info" | "not_checked"; Label()

type Finding struct {
    ID                string        // model.MakeID("PREFIX", target, component, title) — стабильный
    TargetURL         string        // Target.NormalizedURL
    Component         string        // nginx / IIS / ASP.NET / "HTTP security headers" ...
    Version           string
    Title             string
    Description       string
    Status            FindingStatus
    Severity          Severity
    SeverityRationale string        // ОБЯЗАТЕЛЬНО: почему такая критичность (Т3)
    CVE               []string
    CVSSv31           *float64      // ТОЛЬКО при наличии CVE; иначе nil
    CVSSVector        string        // "CVSS:3.1/AV:N/..." — только вместе с CVE/CVSS
    CVSSSource        string        // "NVD (offline catalog)" / "NVD API" / "OSV.dev" ...
    Category          string        // "cve" для находок cve_lookup
    Evidence          string        // запрос + фрагмент ответа/баннер (без свидетельства находки быть не должно)
    Recommendation    string
    Module            string
    ObservedAt        time.Time
}

type PortFilter struct { Mode string /* "url_only"|"custom" */; Ports []int; Raw string }
type Target struct { RawURL, NormalizedURL, Scheme, Host string; TargetPort int; AllowedPorts []int; HTTPSPort int /* из колонки https_port CSV, 0 — не задан */ } // Slug() — имя файла отчёта
type ServiceInfo struct { Port int; Protocol, Service, Version, Basis, State string }
type CheckResult struct { Module, Status string /* ok|partial|error|skipped */; Findings []Finding; Services []ServiceInfo; Limitation, Error string; DurationMs int64 }
type TargetReport struct { Target; Status /* ok|partial|failed */; StartedAt, FinishedAt; DurationMs; ChecksExecuted []string; CheckResults []CheckResult; Services []ServiceInfo; Findings []Finding; Limitations []string; SummaryCounts map[Severity]int }
type TargetSummaryRow struct { URL, Host string; Port int; Status, ReportSlug string; FindingsBySev map[Severity]int; TotalFindings int; Services []ServiceInfo; DurationMs int64; Limitations []string; Error string }
type SummaryReport struct { GeneratedAt; SourceFile; PortFilter; TotalTargets, SucceededTargets, FailedTargets int; TotalFindingsBySeverity map[Severity]int; Targets []TargetSummaryRow; TopPriorities []Finding; Limitations []string }
```

Полные определения и JSON-теги — в `internal/model/model.go` (JSON-имена в snake_case).
**Шаг 6:** поле `CVSSVector` (`json:"cvss_vector,omitempty"`) добавлено — заполняется только у находок с CVE; добавлено `Category` (`json:"category,omitempty"`).

### 4.2. `internal/checks`

```go
type Config struct { Timeout time.Duration; Limiter *ratelimit.Limiter; UserAgent string }
func (c Config) Wait(ctx context.Context) error // вызывать ПЕРЕД КАЖДЫМ сетевым запросом

type Check interface {
    Name() string
    Run(ctx context.Context, target model.Target, cfg Config) model.CheckResult
}
func NewRegistry() *Registry; (*Registry).Register(Check) error; MustRegister; Names(); All(); Get(name)
func DefaultRegistry() *Registry // сюда добавлять новые модули: r.MustRegister(NewModule{})
```

Правила модуля: уважать `ctx`; `cfg.Wait(ctx)` перед каждым запросом; не паниковать (но паника будет перехвачена оркестратором); при частичных данных — `Status: partial` + `Limitation`; при неудаче — `Status: error` + `Error`; если проверку нельзя выполнить (например, нет разрешения на порт) — `skipped` + `Limitation`, а при необходимости находка со статусом `not_checked`. Не-nil слайсы в результате желательны. Заполнять `TargetURL`, `Module`, `ObservedAt`, `ID`.

### 4.3. `internal/scope`

```go
func ParsePortFilter(spec string) (model.PortFilter, error)
func ParseTarget(rawURL string, pf model.PortFilter) (model.Target, error) // http/https, нормализация, AllowedPorts
func SameHost(base, next *url.URL) bool // только сравнение хоста; для редиректов НЕ использовать
func AllowRedirect(target model.Target, next *url.URL) bool // политика редиректов (Шаг 2.5)
const MaxPorts = 1000
```

AllowedPorts: `url_only` → `[порт цели]`; `custom` → фильтр ∪ {порт цели}. Любой модуль, лезущий на порт вне `AllowedPorts`, нарушает красную линию №2. Любые редиректы — только через `scope.AllowRedirect`: тот же хост (без учёта регистра), схема http/https, эффективный порт (включая 80/443 по умолчанию) ∈ `target.AllowedPorts`, путь внутри префикса пути цели (граница сегмента, `path.Clean`; защита общего прокси `/team-03` ≠ `/team-04`). Каждый редирект ждёт слот rate limiter (`cfg.Wait`).

**Точный контракт `AllowRedirect` (Шаг 3.1):** тот же хост (без учёта регистра); схема http/https; эффективный порт (80/443 по умолчанию) ∈ `target.AllowedPorts`; путь сравнивается по `EscapedPath()` (шестнадцатеричные цифры percent-кодировки нормализуются к одному регистру) и должен лежать внутри префикса пути цели с границей сегмента (`/team-03` ≠ `/team-04`, `/app` ≠ `/app-other`). **Внутри исходного префикса цели** закодированный `%2f` допускается, если он присутствует в самом URL цели (цель `/a%2fb/` → `/a%2fb/x` разрешён). **Вне префикса и в дописанных после префикса сегментах** закодированные разделители и точки — `%2f`/`%2F`, `%5c`/`%5C`, `%2e`/`%2E` — и обратная косая `\` отклоняются (защита от обхода префикса через `..`/разделители). Каждый редирект и каждый служебный путь модулей проверяются этой функцией до запроса; каждый запрос/редирект ждёт слот rate limiter (`cfg.Wait`).

### 4.4. `internal/orchestrator`

```go
type Config struct { Registry *checks.Registry; RequestTimeout, ModuleTimeout time.Duration; RPS float64; Concurrency int; UserAgent string; PortFilter model.PortFilter; Logf func(string, ...any); CVE cve.Options /* Enabled, Online, CachePath; нулевое значение = стадия выключена */ }
func RunTarget(ctx, target model.Target, cfg Config) model.TargetReport
func RunBatch(ctx, targets []model.Target, sourceFile string, cfg Config) ([]model.TargetReport, model.SummaryReport)
func BuildSummary(reports, sourceFile, pf) model.SummaryReport
func DedupSort(in []model.Finding) []model.Finding // ключ (TargetURL, Component, Title, Port, CVEKey(CVE)): порт и нормализованный набор CVE (верхний регистр, без дублей, отсортирован) входят в ключ, поэтому находки на разных портах и с разными наборами CVE не сливаются; ID находок строится так же через model.MakeFindingID(prefix, f) = MakeID(prefix, TargetURL, Component, Title, Port, CVEKey(CVE)); при дубле находки сливаются: Evidence и Module объединяются (без повторов, сравнение элементов точное), берётся более строгий Status (confirmed>potential>info>not_checked), более высокая Severity, CVE/CVSS сохраняются, при разных непустых Version вторая версия дописывается в Evidence ("Дополнительная версия: ...")
```

Поведение: модули одной цели идут параллельно; **один общий rate limiter на хост (`target.Host`, в `RunBatch` — на все цели и модули хоста)**; таймаут модуля (по умолчанию 3×RequestTimeout) принудительный; recover от паник; ошибки модулей → `Limitations` и статус цели `partial` (`failed`, если ни один модуль не дал ok/partial). TopPriorities — до 20 находок (не info; confirmed/potential), по убыванию критичности.

### 4.5. `internal/report`

```go
func WriteTarget(dir string, tr model.TargetReport) ([]string, error)  // <slug>.json|md|html
func WriteSummary(dir string, s model.SummaryReport) ([]string, error) // summary.json|md|html
func TargetMarkdown(tr) string; func SummaryMarkdown(s) string
```

HTML — самодостаточный (inline CSS, без внешних ресурсов), шаблоны в `templates/` (go:embed). Время в отчётах — UTC+7. Сводка ссылается на отчёты цели относительными ссылками `<slug>.html/.md/.json`.

### 4.6. CLI (`./bin/audit`)

| Флаг | По умолчанию |
|---|---|
| `-url` | — (ровно один из `-url`/`-targets`) |
| `-targets` | — (.txt/.csv) |
| `-ports` | "" (url_only) |
| `-out` | `./reports` |
| `-rps` | 2 (на хост — один лимитер на все цели и модули хоста; допустимо (0, 2], жёсткий потолок 2; иначе ошибка, код 2) |
| `-timeout` | 10s (на запрос; модуль = 3×) |
| `-concurrency` | 3 (целей одновременно) |
| `-ca-file` | "" (PEM с дополнительными доверенными CA; ошибка → код 2) |
| `-cve` | true (стадия cve_lookup; оффлайн-каталог) |
| `-cve-online` | false (NVD/OSV; наружу только (product, version)) |
| `-cve-cache` | "" (файл кэша онлайн-ответов) |
| `-list-checks` | — |

Коды возврата: 0 ок · 1 внутренняя ошибка · 2 неверные аргументы · 3 ошибка загрузки целей · 4 ни одна цель не просканирована · 5 часть целей не просканирована · 130 прервано.
Прогресс пишется в **stderr**, итоговая строка — в stdout. Сводка создаётся только при `-targets`.

### 4.7. Форматы отчётов

- `<slug>.json` — сериализованный `model.TargetReport`; `summary.json` — `model.SummaryReport`. Slug: `<scheme>_<host>_<port>[_<sha1[:8]>]` (хеш добавляется, если в URL есть путь/запрос).
- MD/HTML цели: сводка по критичности → службы → находки (критичность + обоснование, статус, компонент/версия, CVE и CVSS или «не присваивается (нет CVE)», свидетельство, рекомендация) → ограничения → результаты модулей.
- MD/HTML сводки: общие результаты и фильтр портов → таблица по сервисам (статус, службы, счётчики по критичности, ссылки) → приоритеты устранения → ограничения.

## 5. Что реализовано и проверено

- scope (парсинг URL/портов, AllowRedirect), загрузчик .txt/.csv, rate limiter, реестр модулей, оркестратор (параллелизм, таймауты, recover, дедуп, сортировка), отчёты JSON/MD/HTML + сводка, CLI.
- Модуль `http_baseline`: GET; редиректы только через `scope.AllowRedirect` (хост, порт ∈ AllowedPorts, префикс пути цели, отказ при %2f/%5c/%2e), каждый редирект ждёт лимитер; `Finding.Port` = порт итогового URL; раскрытие версий в `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version` (с версией → low/confirmed; без версии → info); отсутствие `X-Content-Type-Options` (low), защиты от фрейминга (только для text/html; X-Frame-Options **или** CSP frame-ancestors; low), `Strict-Transport-Security` (только для итогового HTTPS; medium). Для 3xx проверка заголовков пропускается (Limitation). При ошибке сертификата — повторный GET без проверки только ради заголовков, статус `partial`.
- `tcp_banner` (раздел 3.2): TCP connect строго по `AllowedPorts`, пассивный баннер → TLS handshake → `HEAD <путь цели>` (на порту цели; на дополнительных портах при непустом пути цели HEAD не отправляется вообще — только connect/баннер/handshake, в Limitation пометка), определение службы/версии с основанием, `unknown` при недостатке сведений, открытый порт не считается уязвимостью, находки: Telnet (confirmed, medium; признак — IAC-согласование), FTP (**potential**, medium: обнаружен FTP, поддержка FTPS пассивным баннером не подтверждена) и раскрытия версии не-HTTP службы (info). Внешних сканеров нет: определение служб — собственный код на Go (с Шага 4.1 — также PostgreSQL SSLRequest на 5432 и Redis PING на 6379).
- Службы разных модулей на одном порту объединяются; версия `unknown` выводится как «неизвестна».
- 115 тестов (go test -v -race -count=1 ./... — все PASS): scope, targets, ratelimit, checks, model, report, оркестратор (пакет из 3 целей с недоступной, graceful degradation: паника/зависший модуль/дедуп), e2e CLI.
- **Шаг 6**: стадия `cve_lookup` (`internal/cve`): кандидаты `(product, version)` из services/баннеров/заголовков (без новых запросов к цели); версия unknown/пусто/без цифр → компонент пропускается + Limitation; встроенный каталог 71 CVE (NVD, реальные CVSS v3.1 + вектор + диапазоны; тест пересчитывает баллы по вектору); опциональный онлайн NVD/OSV (`-cve-online`, строго (product, version), кэш `-cve-cache`, откат на каталог при ошибке); находки `potential`, severity строго по CVSS, `module=cve_lookup`, `category=cve`, дедуп (CVE, product, version); отчёты MD/HTML со ссылкой на NVD и вектором. 156 тестов PASS (go test -v -race -count=1 ./...).

- **Шаг 2.5 (исправления по независимому ревью и аудиту кода)** — см. docs/PROGRESS.md: политика редиректов AllowRedirect, HEAD с путём цели и корректным Host, FTP → potential, nmap с бюджетом времени и без потери результатов, слияние дублей, общий лимитер на хост, Server без версии → unknown, нет header-находок на ответах ≥400, экранирование ~~~ в Markdown, пересчёт счётчика закрытых портов после nmap.

- **Шаг 2.6 (фикс 4 точек ревью)**: нет `HEAD /` на доп. портах при непустом пути цели; `AllowRedirect` отклоняет `%2f`/`%5c`/`%2e`; `Finding.Port` + `MakeFindingID`/ключ `DedupSort` с портом и нормализованными CVE, `joinUnique` без `strings.Contains`, разные версии сохраняются в Evidence; документация и тест реального процесса nmap (fake-скрипт в PATH).
- **Шаг 3**: модули `tls_audit` (сертификат: срок/ещё не действителен/<30 дней/имя/недоверенный или самоподписанный/MD5-SHA1/RSA<2048; TLS 1.0 и 1.1 отдельными handshake; RC4/3DES — medium, CBC без AEAD — low; для http-цели — находка «HTTP без шифрования» и при 443 ∈ AllowedPorts — доступность HTTPS и редирект) и `http_security` (CSP/Referrer-Policy/Permissions-Policy только для HTML; слабый HSTS; cookies с маскированием значений; CORS-проба с Origin audit-cors-check.invalid; OPTIONS Allow → potential; TRACE → confirmed только при эхо маркера). Оба модуля — только стандартная библиотека, cfg.Wait перед каждым соединением/запросом, Port в находках.

- **Шаг 3.1 (5 правок ревью PR #2 + go.mod + контракт AllowRedirect)**: тип состояния редиректа HTTP→HTTPS (`redirectToHTTPS`/`noRedirect`/`redirectNotEvaluated`; находка «HTTP не перенаправляет на HTTPS» только при `noRedirect`, редирект вне scope → Limitation); CORS-проба со статусом ≥400 не анализируется (Limitation), тексты CORS наблюдательные с тестовым Origin; Limitations о наборе шифров клиента Go и об отказе проб TLS 1.0/1.1; ошибки `leaf.Verify` не проглатываются (IncompatibleUsage / просроченный промежуточный → находка medium, остальное → Limitation с текстом ошибки); белый список атрибутов Set-Cookie в Evidence (прочие → `<redacted-attr>`); `go.mod` → `go 1.22` без строки toolchain (проверено на go1.22.12, go1.26.11, go1.27.3).
- **Шаг 4**: `auth_audit` (один GET, WWW-Authenticate в т.ч. на 401: Basic по HTTP — high, по HTTPS — info; NTLM/Negotiate по HTTP — medium, по HTTPS — info + Limitation «Активный обмен NTLM Type 1 … не выполнялся»; формы с `<input type=password>` на 2xx text/html: HTTP-страница → high, HTTPS-страница с `action="http://…"` → high; **активного NTLM Type 1 нет**) и `exposure_audit` (12 служебных путей строго внутри префикса цели через `AllowRedirect`, без редиректов, калибровка soft-404 двумя заведомо несуществующими путями, находка только при 200 + отличие от калибровки + сигнатура содержимого; в Evidence только имена ключей/секций; debug/stack trace по базовому GET и калибровочным ответам без доп. запросов).

- **Шаг 4.1**: жёсткий потолок `RPS <= 2` (`orchestrator.MaxRPS = DefaultRPS = 2.0`; `EffectiveRPS`: <= 0 → 2, > 2 → 2; CLI отклоняет `-rps` вне (0, 2] с кодом 2). Внешний nmap полностью удалён (`internal/checks/nmap.go`, флаг `-nmap`, `UseNmap`, nmap-тесты); нативный фингерпринтинг усилен: SSH (OpenSSH/Dropbear), FTP (vsFTPd/ProFTPD/Pure-FTPd/FileZilla/Microsoft FTP Service, potential), SMTP (Postfix/Exim/Sendmail/Microsoft ESMTP), POP3/IMAP (Dovecot/Cyrus/Courier), MySQL/MariaDB по пассивному handshake, PostgreSQL по SSLRequest (5432), Redis по PING (6379; +PONG → high «Redis доступен без аутентификации»).

## Подэтап 6.1 (инфраструктура)

- `-ca-file`: `checks.LoadCAPool`; `RootCAs`/`CAFile` в `orchestrator.Config` и `checks.Config`; пул применяется во всех TLS-соединениях сканера.
- CSV: персональные порты (`ports`, `http_port`, `https_port`, `extra_port`). Без `-ports`: порт URL + порты строки; при явном `-ports`: порт URL + (порты строки ∩ `-ports`); строка без портов: прежнее поведение. Scope между целями не переносится.
- HTTP 429: `ratelimit.Limiter.Backoff` — скорость ÷2 (пол 0.25 req/s, потолок 2), пауза `Retry-After` ≤ 30 с; Limitation «адаптивный rate-limit backoff», модуль → partial.
- Проверка: 183 PASS, 0 FAIL (`go test -v -race -count=1 ./...`).

> **Устарело (см. Шаг 10 и Шаг 9):** описание дедупликации «по портам» ниже заменено единым правилом — одна находка на (CVE, product, version) с перечислением портов.

## Шаг 6.2: 6 правок по независимому ревью `internal/cve` (PR #4)

1. **P1 — свидетельства по портам** (`products.go`, `analyze.go`): `Collect` дедуплицирует кандидатов по (product, version, port); находки — по (CVE, product, version, port). nginx/1.18.0 на 80 и 8443 → две находки со своими `Finding.Port`, ID и Evidence. Онлайн-запрос NVD/OSV по (product, version) — один раз за анализ (memo) + дисковый кэш.
2. **P1 — неполные версии** (`version.go`): `Version.Given` (сколько компонентов указано), `Precise` (ожидаемая точность: 2 компонента у OpenSSH/IIS/ASP.NET MVC/Django/PostgreSQL ≥ 10, иначе 3), `MatchBranch` → `BranchAll`/`BranchAmbiguous`/`BranchNone`. «1.20» — ветка 1.20.x, а не 1.20.0: 1.20 vs <1.20.1 → без вывода + Limitation; 1.18 vs <1.20.1 → находка с пометкой «диапазон покрывает всю ветку». Версия отображается как указана.
3. **P1 — неточные компоненты в Limitations** (`Collect` → `Collected{Cands, Unknown, Imprecise, Unrecognized}`): службы без версии, неполные версии (`nginx 1.20 (порт 80/http)`), нераспознанные (`nginx «1»`, `PHP «7»`), версии вне покрытия (`«vsFTPd 3.0.5»`) — из services, заголовков и находок.
4. **P2 — пре-релизы и OSV** (`online.go`): `osvVersion` передаёт версию только если её можно нормализовать точно; `1.2.3-rc1`, `4.2rc1`, `2.0.3+local` → онлайн-запрос не выполняется, Limitation с причиной; `lookup` дополнительно отвергает пре-релиз (`errPrerelease`). Неполные версии в онлайн тоже не уходят.
5. **P2 — строгий CVSS** (`cvss.go`): повтор метрики, неизвестная метрика, недопустимое значение, пустой сегмент, отсутствие любой из 8 базовых метрик → ошибка. Временные/контекстные метрики (E, RL, RC, CR/IR/AR, M*) допускаются с валидными значениями.
6. **P2 — пагинация NVD** (`online.go`): разбираются `totalResults`/`resultsPerPage`/`startIndex`; если записей больше, чем получено, — Limitation «обработана только первая страница (N из T записей)…». Лимит 15 сформулирован как «из полученных записей … показаны 15 с наибольшим CVSS». Пометки хранятся в кэше (`cacheItem.Notes`).

Регрессионные тесты — `internal/cve/step62_test.go` (по одному на правку); `analyze_test.go` обновлён под дедупликацию по порту. `CVSSSource`, тексты применимости и рекомендации проверены: для неполной версии в Evidence явно сказано, что вывод не зависит от недостающих компонентов.

## Шаг 7: встроенный Web UI (`internal/web`)

- **Ядро не переписано**, добавлены точки расширения: `targets.LoadFromReader(r, name, pf)` (`LoadFromFile` вызывает его), `checks.Registry.Subset(names)` (+ флаг CLI `-checks`), `orchestrator.Config.Progress func(ProgressEvent)` (`target_start`/`module_start`/`module_done`/`target_done`; вызывается из разных горутин, на сканирование не влияет).
- `internal/web/addr.go` — `ValidateListenAddr`: `:8080`/`8080`/`localhost:8080` → `127.0.0.1:8080`; non-loopback без `-web-allow-remote` → ошибка (CLI: код 2).
- `internal/web/manager.go` — `RunManager`: один активный запуск (иначе 409), отмена через `CancelFunc`, `orchestrator.RunBatch` + `report.WriteTarget`/`WriteSummary` в `<-out>/runs/<run_id>/`, `run.json` (атомарная запись), история при старте (оборванные → `interrupted`), те же проверки: `rps<=0 || rps>2` → 400 (`EffectiveRPS`), `scope.ParsePortFilter`, `scope.ParseTarget` (только http/https, без userinfo), SSRF-guard (link-local/169.254.169.254, unspecified, multicast, имена metadata, адрес самого UI), `FilePath` с белыми списками и проверкой `filepath.Rel`. `-ca-file` — только из CLI (в UI — имя файла).
- `internal/web/server.go` — маршруты Go 1.22 ServeMux, middleware: заголовки безопасности + CSP, `Cache-Control: no-store` для API, `MaxBytesReader` (2 МиБ), обязательный `X-Audit-UI: 1` для POST, проверка Host при loopback, отказ по `..`/`%2e`/`%2f`/`%5c` до маршрутизации. JSON-тело с `DisallowUnknownFields` (`ca_file` → 400).
- `internal/web/static/{index.html,app.js,app.css}` — без CDN/библиотек; DOM только через `textContent` (данные отчётов недоверенные); ссылки на NVD только для `^CVE-\d{4}-\d{4,}$`.
- CLI: `-web`, `-web-allow-remote`, `-checks`; `http.Server` с таймаутами, остановка по SIGINT/SIGTERM с отменой активного запуска и записью частичных отчётов.
- Тесты: `internal/web/server_test.go` (11: привязка non-loopback, статика/заголовки/конфиг без пути CA, Host/CSRF, валидация 400 включая RPS>2 и ca_file, 413, полный цикл JSON → прогресс → 6 загрузок, multipart TXT/CSV и CSV в поле, 409, отмена, path traversal, история после перезапуска), `cmd/audit/step7_test.go` (2).

## Шаг 8: продакшен-UI, сравнение запусков (Diff) и Docker

- **Diff** (`internal/web/diff.go`): `GET /api/diff?base=<run_id>&head=<run_id>`. Оба ID проверяются `runIDRe` (формат/traversal → 400; запуск не найден → 404; запуск ещё идёт → 409; нет `summary.json` → 404 с пояснением). Читает только сохранённые `summary.json` и `<slug>.json` из `<-out>/runs/<id>/` (новых запросов к целям нет). Цели: `added_targets/removed_targets/common_targets`. Находки ключуются по `ID + Module + Port + Title` (дубли внутри запуска схлопываются, остаётся более критичная): `new` (только в head), `resolved` (только в base), `unchanged` (в обоих; при смене критичности — `base_severity`). Счётчики `new_total/resolved_total/unchanged_total`, `base_/head_/delta_/new_/resolved_by_severity` (все 5 уровней), список по целям с деталями. Для добавленной цели все находки — new, для убранной — resolved.
- **UI-консоль** (`static/{index.html,app.css,app.js}`, полностью офлайн, без CDN/шрифтов): шапка (статус «Готов» / «Идёт скан N/M», активный `-ca-file`, «≤ 2 req/s», «+ Новый запуск», тема Тёмная/Светлая в `localStorage`), боковая навигация + история запусков (бейдж, дата, число целей, мини-счётчики C/H/M). Вкладки: **Новый запуск** (drag-and-drop .txt/.csv с именем/размером и очисткой, карточки модулей с описаниями + «Выбрать все» / «Только базовые» [http_baseline, tls_audit, http_security], RPS 0.25–2.0 + пресеты 0.5/1.0/2.0, порты, таймаут, тумблеры CVE офлайн/онлайн), **Обзор и результаты** (информативный пустой экран; шапка запуска, «Повторить запуск», экспорт summary HTML/MD/JSON + открыть в новой вкладке, прогресс-бар, KPI, SVG donut + бары через `createElementNS`, таблица целей с пилюлями модулей, просмотрщик находок с поиском и фильтрами, карточки с CVSS/CVE/Evidence + «Копировать», журнал событий и пропущенные строки), **Сравнение запусков (Diff)** (селекторы base/head, «Сравнить два последних», KPI Новых (+N)/Исправленных (−M)/Без изменений (K), дельты по критичности, фильтры, список по целям с цветной маркировкой). DOM строится только через `createElement/createElementNS/textContent`; тест `static_test.go` запрещает `innerHTML`/`eval`, инлайновые `style/on*`, внешние URL и экранированный закрывающий тег скрипта.
- **Повтор запуска** подставляет в форму URL целей и настройки прошлого запуска; персональные порты строк CSV (устарело — с Шага 10 входные данные сохраняются и воспроизводятся через `retry_of`) не восстанавливаются (нужно загрузить исходный файл).
- **Docker**: `Dockerfile` (multi-stage `golang:1.22-alpine` → `alpine:3.20`, `CGO_ENABLED=0 -trimpath -ldflags="-s -w"`, пользователь `audit`, `VOLUME /data`, `EXPOSE 8080`, HEALTHCHECK) и `.dockerignore`. `docker` на боксе отсутствует — образ не собирался; проверены эквивалентная команда сборки на go1.22.12 (`CGO_ENABLED=0 go build -trimpath -ldflags="-s -w"`, vet и тесты web/cve) и синтаксис Dockerfile вручную.
- Тесты: `diff_test.go` (3: невалидные ID/traversal → 400, 404 и «нет отчётов» → 404, точные счётчики на фикстурах, реальный diff двух запусков на одном httptest-моке со сменой поведения, 409 для активного запуска), `static_test.go` (1).

## Шаг 8.1: порты из CSV в Web UI

- **Причина жалобы «CVE не определяются» (Web UI):** во всех запусках браузер присылал `ports: "443,80"`. В коде UI такого значения по умолчанию нет (поле было пустым, значение пришло из браузера — ручной ввод или восстановление поля при перезагрузке). Явный `-ports` по контракту 6.1 ограничивает персональные порты CSV (порты строки ∩ -ports), поэтому `extra_port` и нестандартный `https_port` отбрасывались. «Повторить запуск» переносил ту же строку портов в новую форму.
- **Исправлено:** поле «Порты» — `autocomplete="off"`, без `value`, placeholder «пусто = порты из CSV или 80,443»; при загрузке конфигурации форма сбрасывается к значениям по умолчанию (порты пусты, CVE офлайн включена, онлайн выключена); при непустом поле показывается предупреждение, что фильтр ограничит порты CSV; в журнал запуска пишется «внимание: задан фильтр портов…» для CSV-запусков. «Повторить запуск»: `cve` включён, если в запуске явно не было `false`. Контракт загрузчика (6.1) не менялся.
- **Тесты:** `internal/web/ports_test.go`: CSV с `http_port/https_port/extra_port` (HTTP-мок, TLS-мок на нестандартном https_port, TCP-мок с баннером OpenSSH на extra_port) и пустым `ports` — порты попадают в `AllowedPorts`, `HTTPSPort` сохраняется, службы реально обнаружены; тот же CSV с `ports=443,80` — порты отброшены и в журнале есть предупреждение; поле `ports` без `value`, тумблер CVE включён.

## Шаг 9: дедупликация CVE по портам, заголовки CVE, пассивное извлечение версий

- **Дедупликация (internal/cve):** одинаковая пара (product, version) на нескольких портах цели даёт ОДНУ находку на (product, version, CVE). `Port` — основной порт цели, если он среди портов совпадения, иначе минимальный; `Component` — «nginx 1.18.0 (порты 80, 443)» / «… (порт 443)»; в `Evidence` перечислены все порты и основания. ID = MakeID("CVE", цель, product, version, CVE) — не зависит от набора портов (стабилен для Diff). Разные продукты/версии по-прежнему дают отдельные находки. Тест шага 6.2 №1 обновлён под новое поведение.
- **Заголовки CVE:** «CVE-ID: краткая суть (продукт версия)». У каждой записи каталога есть краткое название (`Entry.Title`, таблица `catalogTitles`, ≤ 85 символов, проверяется тестом); для онлайн-записей NVD/OSV — первое предложение описания с обрезкой по границе слова; без описания — прежний формат.
- **Пассивные компоненты (internal/checks, http_baseline):** без новых запросов, только разбор уже полученного ответа `GET /` (тело читается до 512 КБ):
  - заголовки `Via` (только известные прокси/серверы с версией), `X-Generator`/`X-Powered-CMS` (белый список CMS, версия X.Y/X.Y.Z), `X-Jenkins`, `X-Grafana-Version`, `X-AspNet-Version`, `X-AspNetMvc-Version`; для заголовков с версией — находка Low «Раскрытие версии ПО в заголовке …»;
  - HTML: `<meta name="generator">`; `<script src>`/`<link href>` только для белого списка библиотек (jQuery, Bootstrap, Lodash, AngularJS, Moment.js, CKEditor, Swagger UI, Vue.js, React) и только при строгом X.Y.Z в имени файла, сегменте пути (`/jquery/3.4.1/`, `bootstrap@4.3.1`) или в `?ver=`/`?v=` у файла самой библиотеки; хэши сборок и метки времени отвергаются; строка запроса в основание не попадает;
  - подпись стандартной страницы ошибки (4xx/5xx): nginx, Apache HTTP Server, Apache Tomcat, Jetty.
  Компоненты — новое поле `components` в `CheckResult`/`TargetReport` (порт, продукт, версия, вид источника, основание); выводятся в HTML/MD-отчёте цели таблицей «Компоненты ПО» и читаются `cve_lookup` (оффлайн-каталог и, если включено, NVD/OSV). Для клиентских библиотек находки о раскрытии версии не создаются.
- **Каталог:** 71 → 82 записи (сверено с NVD API 2.0 2026-12-12): jQuery CVE-2019-11358, CVE-2020-11022, CVE-2020-11023; Bootstrap CVE-2019-8331; Lodash CVE-2018-16487, CVE-2019-10744, CVE-2020-8203 (NVD: < 4.17.20), CVE-2021-23337; Jenkins CVE-2024-23897 (weekly ≤ 2.441, LTS ≤ 2.426.2; LTS 2.440.1 не затронута); WordPress CVE-2022-21661, CVE-2023-2745 (диапазоны по веткам из CPE NVD). Не включены: CVE-2015-9251 (jQuery) и CVE-2018-14040/14041/14042 (Bootstrap) — у NVD для них только CVSS v3.0. Онлайн: CPE для Jenkins, Grafana, WordPress, Drupal, MediaWiki, TYPO3, Ghost, Squid, Varnish, Jetty, CKEditor, Swagger UI; OSV (npm) для jQuery, Bootstrap, Lodash, AngularJS, Moment.js, Vue.js, React.
- **Тесты:** `internal/cve/step9_test.go`, `internal/checks/step9_passive_test.go` (в т. ч. негативные: `?v=1734001234`, `app.a1b2c3.js`, чужой файл с `?ver=`, jquery-ui, Drupal без X.Y, 200 со «страницей ошибки»).

## Шаг 10: исправления по независимому ревью (BUG-01…BUG-15)

Ревью коммита `a17be71` (репозиторий на боксе не git — хэш не проверяем; перед сдачей зафиксировать фактический коммит). Все проверки — только на синтетических данных и локальных моках (`httptest`/`net.Listen`), к реальным стендам обращений нет.

- **BUG-01 (RPS):** единая строгая проверка `orchestrator.ValidateRPS` (NaN, ±Inf, ≤0, >2 → ошибка) в CLI (код 2) и Web UI (HTTP 400). Ядро (`ratelimit.New`, `EffectiveRPS`, `withDefaults`) приводит любое некорректное значение к 2 req/s и больше **никогда не отключает** ограничитель; `NewForTest` (без потолка) — только для тестов.
- **BUG-02 (429/Retry-After):** `Limiter.Wait` — цикл «ждать → пересчитать слот»: пауза, наступившая после начала ожидания, учитывается уже ждущими горутинами. Пауза > `MaxRetryAfter` (30 с) или не укладывающаяся в срок контекста не сокращается — `Wait` возвращает `*PauseError` (`ErrRetryAfterExceeded`), модуль получает `partial` + ограничение (`http_baseline`/`http_security` не пишут «цель недоступна»); оркестратор помечает `ok→partial`, если во время модуля были отказы по паузе.
- **BUG-03 (изоляция Web UI):** `-web-token`/`AUDIT_WEB_TOKEN` (≥ 16 символов): Bearer или пароль Basic, `ConstantTimeCompare` по SHA-256, `/healthz` без токена. `-web-allow-remote` без токена — код 2; обработчик без токена при `AllowRemote` отвечает 403 (fail-closed). Dockerfile: без `AUDIT_WEB_TOKEN` контейнер не стартует, HEALTHCHECK на `/healthz`.
- **BUG-04/09 (Diff):** ключ находки `module|id|port` (для CVE — `module|id`), без заголовка/версии/критичности; смена критичности/версии/заголовка — категория `changed`. «Исправлено» только с доказательством (отчёт цели в head есть, цель не `failed`, модуль `ok`, порт в `AllowedPorts`; для CVE — цель `ok`); иначе `unverified` с причиной (в т. ч. цель убрана из head). UI: KPI, фильтры «Не перепроверено»/«Изменились», причина в карточке.
- **BUG-05 (статус запуска):** `done` (все цели `ok`) / `partial` (часть `partial`/`failed`) / `failed` (все `failed`, нет целей или ошибка записи) / `canceled` / `interrupted` (остановка сервера сигналом). UI: «Частично».
- **BUG-06/07 (CVE):** CVE без CVSS v3.1 или с несогласованной оценкой сохраняется без выдуманного числа (`Entry.Unscored`, условная критичность `UnscoredSeverity` = «Средняя», обоснование в `severity_rationale`); оценка, опубликованная как 0.0, сохраняется с «Инфо». Политика: онлайн (NVD/OSV) заменяет оффлайн-запись той же CVE (расхождение — в Limitations), оффлайн-only CVE помечаются, при сбое онлайн — только оффлайн + `partial`. Ключ дискового кэша получил префикс `v2|`.
- **BUG-08 (формы):** `stripInert` вырезает комментарии, `<script>`, `<style>`, `<template>`, `<textarea>` до разбора форм (`auth_audit.passwordForms`), длина строки сохраняется.
- **BUG-10 (запись отчётов):** `report.WriteBatch` пишет все отчёты и сводку независимо, ошибки собираются и фиксируются в Limitations сводки; запись файлов атомарна (tmp + fsync + rename). CLI: ошибки в stderr, код 1; Web: статус `failed` с перечнем ошибок.
- **BUG-11 (run.json):** `save()` возвращает ошибку: fsync, переименование, очистка `.tmp`; сбой пишется в журнал и поле `error` запуска.
- **BUG-12 (повтор с CSV-портами):** входные данные запуска сохраняются (`input_meta.json`, `input_urls.txt`, `input_file.bin`; не отдаются через API файлов), `POST /api/runs` принимает `retry_of`; UI использует его при «Повторить запуск». Старые запуски (без входных данных) требуют загрузки файла заново.
- **BUG-13/15 (документация):** README (единое правило дедупликации CVE, политика онлайн/оффлайн, CVE без оценки, шкала критичности без CVE, токен Web UI, коды возврата, лицензии/ИИ-инструменты с **плейсхолдером** подтверждения организаторов), `docs/ARCHITECTURE.md`, этот шаг. **Письменное разрешение организаторов на использование облачного ИИ не приложено — его нужно получить и вписать; в документах оно не выдумывалось.**
- **BUG-14 (сигналы):** CLI слушает SIGINT и SIGTERM; готовые отчёты пишутся сразу после цели (`Config.OnReport`), при сигнале сохраняются частичные отчёты и сводка (код 130), повторный сигнал завершает процесс. Web: `Shutdown` отмечает запуск `interrupted` и сохраняет частичные отчёты.
- **Тесты (новые):** `ratelimit/bug_test.go`, `orchestrator/review_test.go`, `cmd/audit/{review,auth,signal_unix}_test.go`, `web/{auth,review,retry}_test.go`, расширенный `web/diff_test.go`, `report/batch_test.go`, `checks/review_forms_test.go`, дополнения `cve/online_test.go`.
- **Совместимость:** ID/заголовки/компоненты CVE-находок изменились в Шаге 9, а ключ Diff — в Шаге 10, поэтому Diff между запусками «до» и «после» этих шагов покажет находки как новые/не перепроверенные.

## Шаг 11: пассивный движок шаблонов (в стиле Nuclei) и правила OWASP ZAP

Функциональность повторена внутри проекта (stdlib, go 1.22), без внешних бинарников и зависимостей; строго пассивно, ≤ 2 req/s на хост. Тесты — только синтетические `httptest`-моки.

- **Модуль `template_audit`** (`internal/checks/template_engine.go`, шаблоны `internal/checks/templates/*.json` через `go:embed`, флаг `-templates-dir` для пользовательских JSON). Формат: `id`, `name`, `severity` (info…critical), `category` (technology/exposure/misconfig), `description`, `recommendation`, `cwe`, `severity_rationale`, `status` (confirmed/potential), `method` (**только GET/HEAD**, проверяется при загрузке), `paths` (относительные, без `..`, `%2e`, `?`, `#`, схем; ≤ 8), `matchers` (`status`/`word`/`regex`/`header`, `part` body/header/all, `condition` and/or, `negative`, `case_insensitive`), `matchers_condition` (and по умолчанию), `extractors` (regex, `product` — литерал или `$N`, `version_group`; версия проверяется строгим шаблоном). Неизвестные поля JSON, дубликат `id`, шаблон без позитивного word/regex/header-matcher или с `part: body` у HEAD — ошибка загрузки (CLI: код 2).
- **Защита от ложных срабатываний:** калибровочный GET на несуществующий путь — ответ, совпадающий с ним (SPA-fallback, JSON catch-all, в т.ч. с эхом пути), не анализируется; без matcher статуса засчитываются только 2xx; во встроенных JSON-шаблонах негативные matchers на `<!doctype html`/`<html`, проверки Content-Type и структурных ключей.
- **Запросы:** один запрос на уникальный путь (несколько шаблонов на одном пути — один GET), общий лимитер хоста, scope (строго внутри префикса URL цели, без редиректов), таймауты, `-ca-file`, 429/Retry-After (`PauseError` → partial). Пути, которые опрашивает `exposure_audit`, шаблонами не запрашиваются. Встроенные: 13 путей + 1 калибровка ≈ 7 с при 2 req/s.
- **Встроенные шаблоны (10):** `spring-boot-actuator-info` (`actuator/info`, low, версия Spring Boot → компонент), `spring-boot-actuator-env` (`actuator/env`, medium, значения не копируются), `openapi-spec-alt-paths` (`swagger.json`, `v3/api-docs`, low), `app-version-endpoint` (`version`, `api/version`, `api/v1/version`, info), `prometheus-actuator-metrics` (`actuator/prometheus`, low, Go/Prometheus → компоненты), `wordpress-rest-api` (`wp-json/`, info), `apache-server-status` (`server-status`, medium, Apache → компонент), `npm-package-json`, `composer-json` (low), `graphql-ide` (`graphql`, GraphiQL/Playground, low).
- **Связка с CVE:** извлечённые (product, version) попадают в `CheckResult.Components` (`kind: template`, основание `template <id>: <path>`) и проверяются `cve_lookup`; в `componentProducts`/NVD CPE добавлены Spring Boot (`vmware:spring_boot`), Go (`golang:go`), Prometheus.
- **Правила в стиле OWASP ZAP** (`internal/checks/zap_rules.go`, по уже полученному ответу `GET /` модуля `http_security`, 0 доп. запросов): CSP (10055) — `'unsafe-inline'` (без nonce/hash/`strict-dynamic`) или `'unsafe-eval'` → low, источники-шаблоны `*`/`http:`/`https:`/`data:` в `script-src`/`default-src` (без `strict-dynamic`) → medium (находка «Ослабленная политика Content-Security-Policy» расширена); Mixed Content (10040) — `<script src>`, `<link rel=stylesheet>`, `<iframe>`/`<frame>`/`<embed src>`, `<object data>` по `http://` на HTTPS-странице → medium, форма без пароля с `action=http://` → low (комментарии, `<template>`, `<noscript>`, `<textarea>`, `<style>`, тела скриптов исключаются); частный IPv4 (RFC 1918) в `X-Backend-Server`/`X-Upstream`/`Content-Location`/`Via`/`X-Real-Server` (2) → low; `X-Debug-Token`/`X-Debug-Token-Link` (Symfony Profiler) → medium; страница с формой пароля без `Cache-Control: no-store` (10015) → low. Трассировки стека (10023) — расширена `exposure_audit.debugSignature`: Go panic + `goroutine N [running]:`, Java (исключение + ≥ 2 кадра `at …(File.java:N)`), PHP `Fatal error: … in *.php` (без дублирования находок).
- **Прочее:** `Registry.Replace`; Web UI получает полный реестр (с пользовательскими шаблонами) и карточку модуля `template_audit`; `-list-checks` выводит шаблоны. В `TestBatchIntegration` бюджет модулей увеличен (все цели теста на 127.0.0.1 делят лимитер 2 req/s).
- **Тесты (новые):** `checks/template_engine_test.go` (валидация, matchers, extractors, дедуп запросов, SPA-fallback/JSON catch-all/HTML-под-JSON → 0 находок, scope префикса, `-templates-dir`, end-to-end Apache 2.4.49 → CVE-2021-41773), `checks/zap_rules_test.go` (позитив/негатив по каждому правилу, `<script src="http://…">` в комментарии → нет Mixed Content, 0 доп. запросов, сигнатуры стек-трейсов), `cmd/audit/templates_flag_test.go`, расширен CSP-тест в `http_security_test.go`.

## 6. Модули и правила для новых проверок

Требования к каждому модулю против ложных срабатываний (ложная находка хуже пропущенной):
- нет технического свидетельства → нет находки (максимум `not_checked`/Limitation);
- не угадывать версии; версия неизвестна → статус `potential` либо вообще не находка;
- `confirmed` — только прямое наблюдение (заголовок, баннер, ответ сервера); `potential` — косвенный признак (совпадение версии с CVE без подтверждения конфигурации);
- CVSS — только при CVE, с вектором и источником; иначе `nil` + `SeverityRationale`;
- каждая находка: Evidence (запрос + фрагмент ответа), Recommendation, SeverityRationale;
- для каждого модуля тест на `httptest` с «чистым» сервером, на котором **ложных находок быть не должно**.

| # | Модуль / файл | Что делает | Особые требования |
|---|---|---|---|
| 1 | Реализовано как `tcp_banner` (`internal/checks/tcp_banner.go`, `tcp_banner_parse.go`) | `net.DialTimeout` по `target.AllowedPorts`, граб баннера (для HTTP — HEAD/GET, для остальных — read с таймаутом), `ServiceInfo` (state open/closed/filtered, Basis = «баннер»/«ответ HTTP»). Без внешних инструментов (внешний nmap удалён на Шаге 4.1); на типовых портах 5432/6379 — безопасные read-only пробы PostgreSQL SSLRequest / Redis PING | Строго AllowedPorts; не больше rate limit; не слать нестандартных пейлоадов; только своя логика (Т4); частота ≤ 2 req/s на хост |
| 2 | Реализовано как `tls_audit` (`internal/checks/tls_audit.go`; планировалось `tls.go`, редирект проверяется через `AllowRedirect`, не `SameHost`) | `crypto/tls`: поддерживаемые версии TLS 1.0–1.3 (по одному рукопожатию на версию), слабые шифры (RC4/3DES/CBC-only — по списку suite), сертификат: срок, CN/SAN vs host, самоподписанный, цепочка, длина ключа; редирект HTTP→HTTPS (`SameHost`) | Только рукопожатия; для не-HTTPS цели — `skipped`; версии TLS 1.0/1.1 — только если рукопожатие реально прошло; Go 1.27 может не уметь старые suites — фиксировать Limitation, а не молчать |
| 3 | Реализовано как `http_security` (`internal/checks/http_security.go`; cookies, CORS, OPTIONS/TRACE, CSP/Referrer/Permissions/слабый HSTS) | Set-Cookie: `Secure` (на HTTPS), `HttpOnly`, `SameSite`; CORS: `Access-Control-Allow-Origin: *` вместе с `Allow-Credentials: true` или отражение произвольного `Origin` (один запрос с `Origin: https://audit.invalid`); методы через `OPTIONS` (`Allow`): TRACE/PUT/DELETE; Referrer-Policy / Permissions-Policy / CSP | Cookies: не считать «сессионными» без признаков (имя, значение); флаг для не-чувствительных cookie — `low`/info; CORS: `*` без credentials — не уязвимость высокой критичности |
| 4 | Реализовано как `auth_audit` (`internal/checks/auth_audit.go`; **активный NTLM Type 1 НЕ выполняется** — строго пассивный режим, только заголовок WWW-Authenticate + Limitation) | `WWW-Authenticate`: NTLM/Negotiate/Basic; Basic по HTTP (без TLS) — confirmed; NTLM-challenge: безопасный запрос `Authorization: NTLM <Type1>` без учётных данных → разбор Type2 (NetBIOS/DNS-имя домена и хоста) — **без логина и подбора** | Это не «обход аутентификации»: отправляется только пустой Type1; если сомневаешься — ограничься заголовком |
| 5 | Реализовано как `exposure_audit` (`internal/checks/exposure_audit.go`; 12 путей: .env, .git/HEAD, appsettings(.Development).json, web.config, swagger/v1/swagger.json, openapi.json, swagger/index.html, docs, redoc, nginx_status, metrics — строго внутри префикса цели; robots/sitemap/actuator/server-status/*.axd/js.map не опрашиваются) | Небольшой фиксированный словарь (≤ 25 путей): `/robots.txt`, `/sitemap.xml`, `/swagger`, `/swagger/index.html`, `/openapi.json`, `/.git/HEAD`, `/.env`, `/metrics`, `/actuator`, `/server-status`, `/trace.axd`, `/elmah.axd`, directory listing, `*.js.map` (из ссылок на JS на главной), debug/stack-trace на заведомо несуществующем пути | **Защита от soft-404 у React SPA:** сначала запросить заведомо случайный путь (`/zz-<random>`) и запомнить «отпечаток» (статус, длина, хеш тела, Content-Type); путь засчитывается, только если ответ **отличается** от отпечатка И содержимое соответствует ожидаемому (`.git/HEAD` начинается с `ref:`; `.env` содержит `KEY=`; swagger — JSON с `openapi`/`swagger`; не HTML-оболочка SPA). Никакого брутфорса, без рекурсии, не читать секреты целиком — в Evidence максимум первые ~200 символов, значения маскировать |
| 6 | Реализовано как `internal/cve` + стадия `cve_lookup` в оркестраторе (вместо `internal/fingerprint` и `checks/cve.go`; сопоставление — пост-обработка по уже собранным services) | Извлечение (продукт, версия) из Server/X-Powered-By/X-AspNet-Version/баннеров/HTML (`<meta generator>`, версии JS-библиотек), нормализация в CPE; матч с локальной базой CVE (`data/cve/*.json`, срез NVD/БДУ ФСТЭК, `go:embed` или файл) по диапазонам версий; CVSS v3.1: балл + вектор + источник | **Никакой отправки URL наружу**; онлайн (NVD/OSV) — только (продукт, версия). Совпадение только по версии → `potential`; версия не определена → не искать. Проверить поддержанные/«backported» версии (дистрибутивные пакеты) → `potential` + Limitation. Severity по CVSS: ≥9.0 critical, 7.0–8.9 high, 4.0–6.9 medium, 0.1–3.9 low |
| 7 | Реализовано (Шаг 7: `internal/web`, флаги `-web`/`-web-allow-remote`, API `/api/runs`) — `internal/web/` + `cmd/audit` | **Встроенный Web UI через `go:embed`** (`internal/web/static/*`): ввод URL / загрузка файла целей, поле фильтра портов, запуск, статус по целям и модулям (polling `/api/jobs/{id}`), просмотр отчётов (отдача сгенерированных HTML/MD/JSON), понятные ошибки, история запусков | Это +5 баллов по П2; слушать по умолчанию только `127.0.0.1`; использовать существующие `orchestrator.RunBatch` и `report.*`, не дублировать логику |

Шкала критичности находок без CVE описана в README.md (раздел 7) и docs/ARCHITECTURE.md.

## 7. Как проверять

```bash
cd /workspace/rusal-web-audit
gofmt -l . && go vet ./... && go test -race -count=1 ./...
go build -o bin/audit ./cmd/audit
./bin/audit -list-checks
./bin/audit -targets examples/targets.txt -ports "80,443" -out /tmp/reports   # пакетный режим + summary
```

Сканировать можно только собственные стенды/локальные `httptest`-серверы. Примеры хостов в `examples/` — заглушки (example.*).

## 8. Стиль и ограничения реализации

- Только стандартная библиотека Go (зависимость допустима лишь при веской причине и подходящей лицензии — указать в README).
- Русский язык в сообщениях, находках и отчётах; технические идентификаторы (имена заголовков) — как есть.
- Не добавлять облачных вызовов; не логировать секреты; не следовать редиректам на чужие хосты.
- Новые модули — отдельный файл в `internal/checks/` + регистрация в `DefaultRegistry()` + тесты (в т.ч. отрицательные: «чистый» сервер → 0 находок).

## 9. Шаг 12: финальные правки перед сдачей

- `tls_audit`: при просроченном листовом сертификате цепочка проверяется на середину его срока. Если этот момент не попал в срок действующего сейчас промежуточного или корневого сертификата, находка про просроченный промежуточный сертификат больше не создаётся (раньше она была ложной). Находка про просроченный лист остаётся, в ограничения пишется пояснение. Тест: `TestTLSAuditExpiredLeafUnderValidIntermediateNoFalseChainFinding`.
- `http_baseline`: в ограничении про недоверенный сертификат указан модуль `tls_audit`.
- Сводный отчёт: строка «Фильтр портов» различает порты из URL и порты из списка целей (`PortFilter.CSVPorts`, заполняется в `BuildSummary`).
- `zap_rules.go`: пассивный Mixed Content (img, audio, video, source по `http://` на HTTPS-странице, low) отдельной находкой. Активный остаётся medium. Тест: `TestZAPPassiveMixedContent`.
- Добавлен файл LICENSE (MIT). README переписан, добавлен раздел «Ограничения». docs/ARCHITECTURE.md расширен до полной схемы.
