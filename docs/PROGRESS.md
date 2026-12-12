# Журнал выполнения (PROGRESS)

Проект: `/workspace/rusal-web-audit`. Время — Asia/Krasnoyarsk (UTC+7), 12.12.2026.

> **Примечание.** Записи Шагов 1–2 ниже — исторические: поведение `SameHost` для редиректов, `-rps` «на цель», FTP `confirmed` и таймаут nmap `max(60s, 6×timeout)` обновлено начиная с Шага 2.5 (редиректы — `scope.AllowRedirect`, RPS — на хост, FTP — `potential`, nmap — бюджет дедлайна). Актуальное состояние — в HANDOFF.md.

## Шаги

| # | Шаг | Результат |
|---|---|---|
| 1 | Проверка окружения: `go version` | go1.27.3 linux/amd64, `go` в PATH (/usr/local/bin/go); итоговые проверки на go1.22.12 |
| 2 | `go.mod` | `module rusal-web-audit`, `go 1.22` (сначала было 1.27, понижено в шаге 3.1), внешних зависимостей нет |
| 3 | `internal/model` | Severity(+вес, +русские подписи), FindingStatus, Finding, PortFilter, Target(+Slug), ServiceInfo, CheckResult, TargetReport, TargetSummaryRow, SummaryReport, MakeID |
| 4 | `internal/scope` | ParsePortFilter (списки/диапазоны, 1..65535, дедуп, лимит 1000), ParseTarget (http/https, нормализация, AllowedPorts), SameHost |
| 5 | `internal/targets` | LoadFromFile: .txt/.csv, комментарии, BOM, дедуп по нормализованному URL, LoadError по битым строкам |
| 6 | `internal/ratelimit` | Равномерный лимитер с context (New/Wait), nil-безопасный, rps<=0 = без лимита |
| 7 | `internal/checks` | Интерфейс Check, Registry, DefaultRegistry, модуль http_baseline |
| 8 | `internal/orchestrator` | RunTarget (параллельные модули, таймаут, recover, дедуп/сортировка), RunBatch (concurrency), BuildSummary |
| 9 | `internal/report` | JSON/MD/HTML на цель и summary.{json,md,html}; HTML через html/template (embed), без внешних ресурсов |
| 10 | `cmd/audit` | CLI: -url -targets -ports -out -rps -timeout -concurrency -list-checks, коды возврата |
| 11 | Тесты | scope, targets, ratelimit, checks, model, report, orchestrator (интеграционный), cmd (e2e) |
| 12 | Документация | README.md, docs/HANDOFF.md, docs/PROGRESS.md, examples/targets.{txt,csv}, examples/sample-report |

## Команды проверки и результаты

```bash
cd /workspace/rusal-web-audit
gofmt -l .                     # пусто
go vet ./...                   # без замечаний
go test -v ./...               # 26 тестов PASS, все пакеты ok
go test -race -count=1 ./...   # ok (гонок нет)
go build -o bin/audit ./cmd/audit   # BUILD_OK, бинарник ~13 МБ
```

Результат `go test -v ./...`: **EXIT=0**, пакеты `cmd/audit, checks, model, orchestrator, ratelimit, report, scope, targets` — ok.

Пройденные тесты: TestRunBatchEndToEnd, TestRunUsageErrors, TestHTTPBaselineFindings, TestHTTPBaselineHardenedNoFindings, TestHTTPBaselineHSTSOnlyForHTTPS, TestHTTPBaselineBlocksForeignRedirect, TestHTTPBaselineUnreachable, TestRegistry, TestSeverityWeightOrder, TestSlugUnique, TestBatchIntegration, TestGracefulDegradation, TestCancelledContext, TestLimiterSpacing, TestLimiterUnlimitedAndNil, TestLimiterContextCancel, TestWriteTargetAndSummary, TestParsePortFilter, TestParseTarget, TestParseTargetCustomPorts, TestSameHost, TestLoadTXT, TestLoadCSVWithHeader, TestLoadCSVFirstColumnNoHeader, TestLoadPortFilterApplied, TestLoadErrors.

## Smoke-тест бинарника (реальный)

Временный Python HTTP-сервер на 127.0.0.1:18081 (заголовок `Server: nginx/1.18.0`) + закрытый порт 18082 + строка-мусор:

```bash
printf 'http://127.0.0.1:18081/\nhttp://127.0.0.1:18082/\nbad line\n' > t.txt
./bin/audit -targets t.txt -out out -ports 80,18081 -rps 10 -timeout 3s
```

Итог: код возврата **5** (ожидаемо: одна цель недоступна), создано по 3 файла (json/md/html) на каждую из двух целей + `summary.json/md/html`. Мусорная строка попала в Ограничения сводки, недоступная цель — в «не удалось: 1», на доступной — 3 находки низкой критичности (раскрытие версии Server, нет X-Content-Type-Options, нет защиты от фрейминга). Временные файлы удалены; результат сохранён как пример в `examples/sample-report/` (его можно удалить).

## Принятые решения

- Rate limiter создаётся **на цель** (все модули цели делят один лимит); `-concurrency` ограничивает число одновременных целей.
- Таймаут модуля = 3 × `-timeout`; модуль, игнорирующий контекст, всё равно прерывается оркестратором.
- Режим портов `custom`: AllowedPorts = фильтр ∪ {порт из URL}. Порт цели никогда не выпадает из scope.
- Редирект разрешён, если хост совпадает и порт тот же либо стандартный для схемы (http→https). Любой другой — не выполняется, пишется в Limitations.
- При ошибке проверки сертификата http_baseline повторяет GET без проверки **только для чтения заголовков**, статус модуля = `partial` с пояснением; настоящая оценка TLS — задача отдельного модуля.
- Код возврата 5 при частично недоступных целях (отчёты при этом созданы).
- Статус цели: ok / partial / failed. failed — ни один модуль не вернул ok/partial.

## Шаг 2: Модуль TCP-портов и баннеров (`tcp_banner`)

Время: 12.12.2026, ~12:03–12:15 (UTC+7). Требование кейса — раздел 3.2 «Проверка TCP-портов и определение служб».

### Что сделано

- `internal/checks/tcp_banner.go` — модуль `tcp_banner`: сканирует **только** `target.AllowedPorts`; перед каждым подключением `cfg.Wait(ctx)`; таймаут на порт `min(cfg.Timeout, 3s)`; до 4 портов одновременно; пассивное чтение баннера ~700 мс; если пусто — TLS handshake (InsecureSkipVerify только для идентификации TLS, версия TLS и ALPN в основании), затем `HEAD / HTTP/1.1` с `Host` и `Connection: close`; при TLS — `HEAD` поверх TLS (https).
- `internal/checks/tcp_banner_parse.go` — разбор баннеров (SSH, FTP, SMTP, POP3, IMAP, MySQL, Telnet, Redis, HTTP) и формирование обоснованных находок.
- `internal/checks/nmap.go` — опциональное обогащение `nmap -sV` (флаг `-nmap`), разбор XML, защита scope (порты вне AllowedPorts из вывода nmap игнорируются).
- `checks.Config.UseNmap`, `orchestrator.Config.UseNmap`, флаг CLI `-nmap` (по умолчанию выключен).
- `tcp_banner` зарегистрирован в `DefaultRegistry()` рядом с `http_baseline`.
- Оркестратор: службы от разных модулей на одном порту объединяются (порт+протокол), основания склеиваются, таблица сортируется по порту.
- Отчёты: версия `unknown`/пустая выводится как «неизвестна» (MD, HTML, сводка).
- `internal/checks/tcp_banner_test.go` — 14 тестов модуля.

### Проверки

```bash
gofmt -l .                     # пусто
go vet ./...                   # без замечаний
go test -race -count=1 ./...   # ok, гонок нет
go test -v -count=1 ./...      # 40 тестов PASS (было 26)
go build -o bin/audit ./cmd/audit   # BUILD_OK
./bin/audit -list-checks       # http_baseline, tcp_banner
```

Новые тесты: TestTCPBannerSSH, TestTCPBannerFTPInsecure, TestTCPBannerSMTPNoVersion, TestTCPBannerHTTPProbe, TestTCPBannerHTTPSProbe, TestTCPBannerSilentPort, TestTCPBannerClosedPort, TestTCPBannerStrictAllowedPorts, TestTCPBannerEmptyAllowed, TestTCPBannerParallelManyPorts, TestParseBanner, TestParseNmapXML, TestNmapEnrichment, TestDefaultRegistryHasTCPBanner.

Smoke-тест бинарника на локальных моках (HTTP 18081, SSH 18022, FTP 18021, «молчащий» 18099, закрытый 18082):

- `-url http://127.0.0.1:18081/ -ports 18021,18022,18081,18082,18099` → статус ok, 6 находок; таблица служб: 18021 ftp vsFTPd 3.0.5, 18022 ssh OpenSSH 8.9p1, 18081 http, 18099 unknown / «неизвестна»; закрытый 18082 в службы не попал; ограничение «проверено портов: 5 …; открыто: 4; закрыто: 1». Находки tcp_banner: «Доступен незашифрованный протокол FTP» (medium) + 2 × «Раскрытие версии сетевой службы в TCP-баннере» (info).
- без `-ports` → проверена только служба порта цели (18081), строгий scope.
- `-nmap` (nmap в системе не установлен) → ограничение «-nmap включён, но nmap не найден в PATH; использованы результаты собственного TCP-сканера», результаты своего сканера сохранены.
- Пример вывода: `examples/sample-report-tcp/`. Временные файлы smoke-теста удалены.

### Принятые решения

- Открытый порт сам по себе **не** находка (прямое указание кейса, Т2). Закрытые порты не считаются ошибкой.
- Версия не угадывается по номеру порта; если баннер не содержит версию — `unknown`.
- Ответ `220` без признаков FTP/SMTP → служба `unknown` (не угадываем).
- Раскрытие версии HTTP `Server` уже фиксирует `http_baseline`, поэтому tcp_banner создаёт info-находку о версии только для не-HTTP баннеров (без дублей).
- Telnet/FTP без TLS → medium, confirmed (баннер/согласование — прямое свидетельство).
- Если порт цели закрыт, `tcp_banner` завершается `ok` (проверка выполнена), поэтому недоступная по HTTP цель получает статус `partial`, а не `failed`; причина фиксируется в ограничениях. Интеграционный тест обновлён под это поведение.
- Таймаут nmap: max(60s, 6×timeout).

### Ограничения

- nmap на машине разработки отсутствует, поэтому реальный запуск nmap не проверялся; проверены разбор XML и логика обогащения на фикстуре.
- Молчащие не-HTTP/TLS службы (например, некоторые БД) останутся `unknown` — это честный результат, а не ошибка.
- Модуль не проверяет UDP.

## Шаг 2.5: Исправления по итогам независимого ревью и внутреннего аудита кода

Точечные правки без переписывания каркаса; на каждое исправление есть тест.

| # | Исправление | Файлы | Тесты |
|---|---|---|---|
| 1.1 | Политика редиректов `scope.AllowRedirect`: хост (без регистра), http/https, эффективный порт ∈ AllowedPorts (80/443 — только если разрешены), префикс пути цели; `http_baseline` использует её и ждёт лимитер на каждом редиректе | internal/scope/scope.go, internal/checks/http_baseline.go | TestAllowRedirect, TestHTTPBaselineRedirectToAllowedPort, TestHTTPBaselineRedirectOutsidePathPrefix, TestHTTPBaselineRedirectsRespectRateLimit |
| 1.1 | `tcp_banner` HEAD: путь цели вместо `/` (на порту цели), `Host: host:port` для нестандартных портов; закрытие соединений по ctx через `context.AfterFunc` | internal/checks/tcp_banner.go | TestTCPBannerHeadUsesTargetPathAndHostPort |
| 1.3 | FTP: finding `potential`/medium, заголовок «Обнаружен FTP-сервис; поддержка принудительного TLS (FTPS) пассивным баннером не подтверждена» (меньше риск ложного срабатывания, Т2) | internal/checks/tcp_banner_parse.go | TestTCPBannerFTPInsecure (обновлён) |
| 1.4 | nmap: `-n`, `--host-timeout`, бюджет = дедлайн ctx − 3 с (без дедлайна min(45 с, 3×Timeout)); при сбое/таймауте nmap свои службы и находки сохраняются, статус `partial` + причина в Limitation; `runModule` не затирает частичный результат, вернувшийся после истечения ctx (grace 1 с) | internal/checks/nmap.go, internal/checks/tcp_banner.go, internal/orchestrator/orchestrator.go | TestNmapBudgetAndArgs, TestTCPBannerNmapFailureKeepsPartialResults, TestTCPBannerNmapUsesContextBudget, TestRunModuleKeepsLatePartialResult |
| 1.5 | Дедуп сливает Evidence/Module, берёт строже Status (confirmed>potential>info>not_checked), выше Severity, сохраняет CVE/CVSS (функция называется `DedupSort`) | internal/orchestrator/orchestrator.go | TestDedupMergesEvidenceStatusSeverity |
| 1.7 | В `RunBatch` один `ratelimit.Limiter` на `target.Host` для всех целей и модулей хоста | internal/orchestrator/orchestrator.go | TestRunBatchSharedHostLimiter |
| bug | `ServiceInfo.Port` в http_baseline берётся из итогового URL | internal/checks/http_baseline.go | TestHTTPBaselineRedirectToAllowedPort |
| bug | `Server` без версии → Version `unknown`, заголовок сохраняется в Basis | internal/checks/http_baseline.go | TestHTTPBaselineServerWithoutVersionIsUnknown |
| bug | Ответы ≥400: header-находок нет (только Limitation, статус partial) | internal/checks/http_baseline.go | TestHTTPBaselineSkipsHeaderFindingsOnErrorStatus |
| bug | Markdown: разделитель блока `~~~` удлиняется, если `~~~` есть в Evidence | internal/report/report.go | TestMarkdownFenceSurvivesTildesInEvidence |
| bug | Счётчик «закрыто/фильтруется» пересчитывается после обогащения nmap | internal/checks/tcp_banner.go | TestTCPBannerNmapClosedCounterConsistent |

Итог проверки: `gofmt -l .` — пусто; `go vet ./...` — чисто; `go test -v -race -count=1 ./...` — 55 тестов верхнего уровня PASS, 0 FAIL (все 8 пакетов ok); `go build -o bin/audit ./cmd/audit` — успешно.

Изменения поведения: в строгом режиме (без `-ports`) редирект http→https:443 теперь блокируется, если 443 не в AllowedPorts (фиксируется в Limitation); RPS теперь считается на хост, а не на цель.

## Шаг 2.6 + Шаг 3: фикс 4 точек ревью и модули `tls_audit` / `http_security`

### Шаг 2.6 — фикс 4 точек
| # | Исправление | Файлы | Тесты |
|---|---|---|---|
| 1 | `tcp_banner`: на портах ≠ порт цели при непустом пути цели (≠ `/`) HEAD не отправляется ни по HTTP, ни поверх TLS (только connect, баннер, TLS handshake); в Limitation — «HTTP-зонд на дополнительных портах пропущен из-за ограничения пути цели»; на порту цели HEAD идёт с путём и query | internal/checks/tcp_banner.go | TestTCPBannerNoHeadOnExtraPortsWhenTargetHasPath, TestTCPBannerHeadOnExtraPortsWithRootPath, TestTCPBannerHeadUsesTargetPathAndHostPort (обновлён) |
| 2 | `AllowRedirect` сравнивает по `EscapedPath()` (шестнадцатеричные цифры нормализуются), отклоняет `%2f`/`%2F`/`%5c`/`%2e` и обратную косую вне префикса цели; цель с `%2f` в пути сравнивается по закодированному префиксу | internal/scope/scope.go | TestAllowRedirectEncodedSeparators (21 случай: %2f, %2F, %5c, %2e%2e, %2E%2E, //evil.com, app-other, trailing slash, цель с %2f) |
| 3 | `Finding.Port` (`json:"port,omitempty"`) заполняется всеми модулями; `model.MakeFindingID` и ключ `DedupSort` включают порт и нормализованный (верхний регистр, отсортированный, без дублей) список CVE; `joinUnique` — точное сравнение элементов по `sep` (без `strings.Contains`); `mergeFindings` дописывает `Дополнительная версия: …` при разных версиях; CVE при слиянии нормализуются | internal/model/model.go, internal/orchestrator/orchestrator.go, internal/checks/http_baseline.go, internal/checks/tcp_banner_parse.go | TestDedupDifferentPortsNotMerged, TestDedupDifferentCVENotMerged, TestJoinUniqueKeepsSubstrings, TestMergeKeepsDifferentVersions, TestFindingPortSetByModules |
| 4 | Документация: README (FTP `potential`, политика HEAD, `-out ./submission/reports`, `-nmap` вне лимитера, `moduleGrace = 1s`), HANDOFF (`SameHost`→`AllowRedirect`, `-rps` на хост, `HEAD`), подсказка `-rps` в `cmd/audit/main.go`, пометка об исторических записях; `examples/sample-report-tcp/` перегенерирован; тест реального процесса nmap (fake-скрипт в PATH: флаги, порты только из AllowedPorts, убийство процесса при отмене ctx) | README.md, docs/, cmd/audit/main.go, examples/ | TestRealNmapProcessReceivesFlagsAndPorts, TestRealNmapProcessKilledOnContextCancel |

### Шаг 3 — модули
- `tls_audit` (internal/checks/tls_audit.go): handshake через `net.Dialer` + `tls.Client` (`InsecureSkipVerify` только чтобы получить цепочку, дальше ручная проверка `VerifyHostname` / `Verify` отдельно от срока, чтобы проблемы не маскировали друг друга); каждое соединение — после `cfg.Wait`; только порты из `AllowedPorts`. ServiceInfo `https`, версия `unknown`, Basis «TLS handshake: TLS 1.3, TLS_…».
- `http_security` (internal/checks/http_security.go): GET (редиректы через `AllowRedirect` + лимитер), затем GET с Origin, OPTIONS и TRACE; fallback на `InsecureSkipVerify` с `partial` при ошибке сертификата; ответы ≥400 и редиректы не анализируются.
- Тесты: tls_audit_test.go (14), http_security_test.go (12); сертификаты генерируются на лету (`crypto/ecdsa`/`crypto/rsa` + `x509.CreateCertificate`), для изоляции проверок используется тестовый УЦ через `tlsAuditRoots`.
- Ограничения: клиент Go определяет TLS 1.0/1.1 только своим рукопожатием (отказ = «не поддерживается», находки нет); слабые шифры определяются по шифру, выбранному при обычном handshake (набор клиента Go по умолчанию не предлагает RC4/3DES); тело ответа не анализируется (CSP/Referrer в `<meta>` не учитываются, об этом сказано в описании находки); для http-цели проверка HTTPS идёт только на порту 443, если он входит в `AllowedPorts`.

Итог проверки Шага 2.6 + 3: `gofmt -l .` — пусто; `go vet ./...` — чисто; `go test -v -race -count=1 ./...` — 92 теста PASS, 0 FAIL, 0 SKIP (8 пакетов ok); `go build -o bin/audit ./cmd/audit` — успешно; `./bin/audit -list-checks` — http_baseline, tcp_banner, tls_audit, http_security. Smoke: локальный http-сервер с моками FTP/SSH (`examples/sample-report-tcp/` перегенерирован) и локальный HTTPS с самоподписанным сертификатом — отчёты построены, значение cookie в отчётах отсутствует.

## Шаг 3.1 + Шаг 4: правки ревью PR #2 и модули `auth_audit` / `exposure_audit`

### Шаг 3.1 — правки ревью PR #2
| # | Исправление | Файлы | Тесты |
|---|---|---|---|
| 1 | `tls_audit`: тип `redirectState` (`redirectToHTTPS` / `noRedirect` / `redirectNotEvaluated`) и `classifyHTTPSRedirect`. Редирект на HTTPS вне scope → Limitation «Редирект HTTP→HTTPS ведёт вне scope и не оценён», без находки; 3xx на не-HTTPS и прочие статусы — тоже «не оценено». Находка «HTTP не перенаправляет на HTTPS» (low) — только при `noRedirect` (2xx без редиректа) | internal/checks/tls_audit.go | TestTLSAuditRedirectOutsideScopeNotEvaluated, TestClassifyHTTPSRedirect |
| 2 | `http_security`: CORS-проба со статусом ≥400 не анализируется — Limitation «CORS-проба вернула статус <код>, заголовки не оценивались»; тексты находок CORS наблюдательные: упоминают тестовый Origin `https://audit-cors-check.invalid` и оговорку «Фактический риск зависит от наличия чувствительных данных и аутентификации на этом эндпоинте» | internal/checks/http_security.go, http_security_test.go | TestHTTPSecurityCORSProbeErrorStatusNotEvaluated (403/404/500), TestHTTPSecurityCORSTextIsObservational |
| 3 | `tls_audit`: Limitation «Проверка шифров ограничена набором, согласованным при стандартном рукопожатии клиента Go (…полный перебор шифров не выполняется)»; при отказе любой пробы TLS 1.0/1.1 — «Отказ проб TLS 1.0/1.1 не гарантирует их отключение на сервере (причиной могли быть ограничения клиента Go или сетевой сбой)» | internal/checks/tls_audit.go | TestTLSAuditCipherAndLegacyLimitations |
| 4 | Ошибки `leaf.Verify` не проглатываются: `x509.IncompatibleUsage` → находка «Назначение сертификата TLS (ExtKeyUsage) не допускает аутентификацию сервера» (confirmed, medium, Port, CVSS nil); просроченный промежуточный сертификат → «Промежуточный сертификат цепочки TLS вне срока действия» (medium); прочие ошибки → Limitation с текстом ошибки (статус partial) | internal/checks/tls_audit.go | TestTLSAuditIncompatibleKeyUsageNotSwallowed (EKU только EmailProtection), TestClassifyVerifyErrorNeverSilent |
| 5 | Set-Cookie в Evidence: значение → `<redacted>`; сохраняются только Path, Domain, Max-Age, Expires, Secure, HttpOnly, SameSite, Partitioned; остальные атрибуты → `<redacted-attr>` | internal/checks/http_security.go | TestHTTPSecurityCookieNonStandardAttrRedacted (`sessionid=topsecret; HttpOnly; SecretMeta=leakme123; Path=/` — ни в Evidence, ни в JSON/Markdown отчёта нет topsecret/SecretMeta/leakme123) |
| 6 | `go.mod`: `go 1.22`, строки `toolchain` нет. Проверено: `go test ./...` на go1.22.12, go1.26.11 и go1.27.3 — ok | go.mod | — |

**Точный контракт `AllowRedirect` (Шаг 3.1):** тот же хост (без учёта регистра); схема http/https; эффективный порт (80/443 по умолчанию) ∈ `target.AllowedPorts`; путь сравнивается по `EscapedPath()` (шестнадцатеричные цифры percent-кодировки нормализуются к одному регистру) и должен лежать внутри префикса пути цели с границей сегмента (`/team-03` ≠ `/team-04`, `/app` ≠ `/app-other`). **Внутри исходного префикса цели** закодированный `%2f` допускается, если он присутствует в самом URL цели (цель `/a%2fb/` → `/a%2fb/x` разрешён). **Вне префикса и в дописанных после префикса сегментах** закодированные разделители и точки — `%2f`/`%2F`, `%5c`/`%5C`, `%2e`/`%2E` — и обратная косая `\` отклоняются (защита от обхода префикса через `..`/разделители). Каждый редирект и каждый служебный путь модулей проверяются этой функцией до запроса; каждый запрос/редирект ждёт слот rate limiter (`cfg.Wait`).

### Шаг 4 — модули
- Общий помощник `internal/checks/http_fetch.go` (`scopedFetcher`): прокси отключён, без keep-alive; перед каждым запросом и редиректом `cfg.Wait`; редиректы (если включены) — только через `scope.AllowRedirect`, лимит редиректов; при ошибке сертификата на HTTPS — повтор без проверки (модуль → partial, сертификат фиксирует tls_audit); тело читается не более maxBody.
- `auth_audit` (internal/checks/auth_audit.go): один GET цели (редиректы через AllowRedirect), `Finding.Port` = порт итогового URL. WWW-Authenticate разбирается с удалением строк в кавычках (слова в `realm` не принимаются за схемы). Basic по HTTP — confirmed high, по HTTPS — info; NTLM/Negotiate по HTTP — medium, по HTTPS — info; при NTLM/Negotiate — Limitation «Активный обмен NTLM Type 1 для извлечения метаданных домена не выполнялся в рамках строго пассивного режима». Формы (только 2xx + text/html, тело ≤ 256 КБ) с `<input type=password>`: итоговый HTTP и action пустой/относительный/`http://` → high «Форма ввода пароля передаётся по незашифрованному HTTP»; итоговый HTTPS и `action="http://…"` → high «Форма ввода пароля на HTTPS-странице отправляет данные на незашифрованный HTTP». Evidence — только итоговый URL и значение action. Никаких POST, логинов и подбора.
- `exposure_audit` (internal/checks/exposure_audit.go): базовый префикс = путь цели без query/fragment с завершающим `/`; для подкаталога — Limitation «Служебные пути проверялись строго внутри префикса URL цели; корневые пути хоста вне префикса не опрашивались». Каждый URL проверяется `AllowRedirect` до запроса, редиректы не выполняются (3xx никогда не находка). Калибровка soft-404: `__audit_soft404_probe_a7f3k9` и `__audit_soft404_probe_b2m8q4.json` (статус, Content-Type, размер, SHA-256 тела с вырезанным пробным путём); без калибровки служебные пути не проверяются. Двойная валидация: строго 200, хеш тела отличается от калибровки, содержимое проходит валидатор пути (.env — ≥2 строк KEY=VALUE, не HTML, high, только имена ключей; .git/HEAD — `ref: refs/heads/` или 40 hex, high; appsettings*.json — JSON-объект с характерным ключом, high при ConnectionStrings/Jwt/Authentication, иначе medium, только ключи верхнего уровня; web.config — `<configuration` + секция, high, только список секций; swagger.json/openapi.json — low, версия и число paths; swagger/index.html, docs, redoc — маркеры UI, отсутствующие в калибровке, info; nginx_status, metrics — low). Debug/stack trace (ASP.NET Developer Exception Page, Python Traceback/Werkzeug/Django DEBUG, IIS Detailed Errors) — по телам базового GET и калибровочных ответов, без доп. запросов, medium; Evidence — имя сигнатуры, URL, код ответа.
- Оба модуля зарегистрированы в `checks.DefaultRegistry()` (`./bin/audit -list-checks`: http_baseline, tcp_banner, tls_audit, http_security, auth_audit, exposure_audit).
- Тесты: step31_test.go (8), auth_audit_test.go (6), exposure_audit_test.go (9): SPA soft-404 (в т.ч. с путём в теле и «200 OK» на всё) → 0 находок; .env/appsettings/web.config — значения не попадают ни в Evidence, ни в JSON/Markdown отчёта; .git/HEAD high, openapi/nginx_status/metrics low, Swagger UI info, маркер в soft-404 → нет находки; 3xx → нет находки; подкаталог `/team-03/app1` — все запросы внутри префикса, корень `/` не запрашивается, Limitation есть; debug ASP.NET и Python → medium без утечки содержимого.

Итог проверки Шага 3.1 + 4: `gofmt -l .` — пусто; `go vet ./...` — чисто; `go test -v -race -count=1 ./...` — 115 тестов PASS, 0 FAIL (8 пакетов ok); `go build -o bin/audit ./cmd/audit` — успешно. Smoke: локальный `python3 -m http.server` с целью `/team-03/app1/` (.env с секретом, .git/HEAD, форма пароля; корневой `/.env` вне префикса) — находки .env, .git/HEAD, форма пароля по HTTP; корневой `.env` не запрошен, секрет в отчётах отсутствует, все запросы к серверу внутри префикса.

## Шаг 4.1: жёсткий лимит RPS ≤ 2 и отказ от внешнего nmap в пользу нативного Go-фингерпринтинга

- **RPS ≤ 2 (требование пользователя [pt21u]):** `internal/orchestrator/orchestrator.go` — константы `MaxRPS = 2.0`, `DefaultRPS = 2.0` и `EffectiveRPS(rps)`: `<= 0` → `DefaultRPS`, `> MaxRPS` → `MaxRPS`. Вызывается в `withDefaults()`, поэтому действует и для `RunTarget`, и для `RunBatch` (лимитеры создаются после `withDefaults`). CLI: `-rps` по умолчанию `orchestrator.DefaultRPS` (2), подсказка «лимит запросов в секунду на хост (общий для всех целей и модулей хоста; от >0 до 2, жёсткий потолок 2)»; при `-rps <= 0` или `> 2` — stderr «ошибка: -rps должен быть в диапазоне (0, 2]», код 2.
- **Внешний nmap удалён полностью:** удалены `internal/checks/nmap.go`, флаг `-nmap`, поля `checks.Config.UseNmap` и `orchestrator.Config.UseNmap`, вызов обогащения в `tcp_banner.go`, nmap-тесты в `step25_test.go`, `step26_test.go`, `tcp_banner_test.go`. Ни один `.go`-файл не импортирует `os/exec`; `rg -i nmap cmd internal` — пусто.
- **Нативный фингерпринтинг (`tcp_banner.go`, `tcp_banner_parse.go`), только Go, строго `AllowedPorts`, каждое соединение после `cfg.Wait`:**
  - пассивные баннеры: SSH (OpenSSH, Dropbear — продукт и версия), FTP (vsFTPd, ProFTPD, Pure-FTPd, FileZilla, Microsoft FTP Service — находка по-прежнему potential), SMTP (Postfix, Exim, Sendmail, Microsoft ESMTP, версия из «Version: …»), POP3 (+OK: Dovecot, Cyrus), IMAP (* OK: Dovecot, Courier), MySQL/MariaDB (Initial Handshake: байт протокола 0x0a + версия до NUL, например `8.0.36` или `10.11.6-MariaDB`; MariaDB → служба `mariadb`; клиент ничего не отправляет);
  - PostgreSQL: только порт 5432 и пустой пассивный баннер — 8-байтовый SSLRequest `00 00 00 08 04 d2 16 2f`; ответ ровно из одного байта 'S' или 'N' → `postgresql`, версия `unknown`, Basis «PostgreSQL SSLRequest response»; без авторизации;
  - Redis: только порт 6379 и пустой пассивный баннер — `PING\r\n`; `-NOAUTH` → `redis`, `unknown`; `+PONG` → `redis` + находка confirmed high «Redis доступен без аутентификации»;
  - HTTP/HTTPS — как раньше, включая фикс Шага 2.6 (на доп. портах при непустом пути цели HEAD не отправляется, Limitation).
- **Тесты:** `cmd/audit/step41_test.go` (2: `-rps` 0, -1, 5, 2.5, 100 → код 2; 0.5, 1, 2 принимаются), `internal/orchestrator/step41_test.go` (3: EffectiveRPS, RunTarget и RunBatch реально держат ≤ 2 req/s при RPS 0, -1, 5/20, 50), `internal/checks/step41_test.go` (8: MySQL/MariaDB handshake без отправки байтов, PostgreSQL 'S'/'N' и отказ от иного ответа, Redis +PONG и -NOAUTH, отсутствие проб на нетиповых портах, проба ждёт лимитер, баннеры почтовых/FTP-служб).
- **Адаптация тестов к 2 req/s:** `TestGracefulDegradation` использует реестр из `http_baseline` и тестовых модулей (шесть модулей по умолчанию ждали бы слоты лимитера дольше тестового таймаута модуля 300 мс); CLI e2e `-rps 100` → `-rps 2`. `TestBatchIntegration` проходит без изменений при реальном лимитере 2 req/s.

## Шаг 6: стадия `cve_lookup` — сопоставление (product, version) с CVE и реальным CVSS v3.1

Разрешение владельца: [pt30u] «Да давай 6 шаг».

- **Пакет `internal/cve`** (stdlib, 0 зависимостей): `version.go` (ParseVersion/Compare/ParseRange/InRange/MatchAny: числовое сравнение, суффикс OpenSSH `pN`, пре-релизы; версия без major.minor и `unknown`/`n/a`/пусто — не версия; операторы `>=`, `<`, `<=`, `>`, `=`; И внутри строки диапазона, ИЛИ между строками), `cvss.go` (калькулятор CVSS v3.1 по спецификации FIRST + шкала severity), `catalog.go` (71 CVE по nginx, Apache httpd, OpenSSH, PHP, Tomcat, MySQL, MariaDB, PostgreSQL, Redis, Python, Werkzeug, Django, Flask, uvicorn, Express, IIS), `products.go` (алиасы продуктов, разбор версий из services/баннеров/заголовков; префикс `5.5.5-` у MariaDB снимается), `online.go` (NVD по `cpeName` и OSV.dev; кэш; пейсер NVD; редиректы не выполняются), `analyze.go` (Analyze, сборка находок).
- **Данные каталога** сверены с NVD REST API 2.0 на 12.12.2026 (балл, вектор, CPE-диапазоны). Источник оценки: NVD (primary); если primary нет — CNA/ADP, учтённый в NVD (поле `cvss_source` с пометкой, напр. «NVD (offline catalog); оценка CISA-ADP»). CVE без CVSS v3.1 в NVD в каталог не включены. Для gunicorn, ASP.NET и Node.js подходящих записей нет — компоненты распознаются, но находок не даёт.
- **Модель:** `Finding.CVSSVector` (`cvss_vector`) и `Finding.Category` (`category`, для CVE — `cve`). Соответствие полям из задания: `Confidence=potential` → `Status`, `Check=cve_lookup` → `Module`, `Source` → `CVSSSource`, `CVSS` → `CVSSv31`.
- **Оркестратор:** `Config.CVE cve.Options`; стадия выполняется в `runTarget` после всех модулей и слияния services, до `DedupSort`; в `CheckResults`/`ChecksExecuted` появляется `cve_lookup`. Пропуск неизвестных версий и оффлайн-оговорка — только Limitation (статус цели не ухудшается); откат с онлайн-источника → статус стадии `partial`.
- **CLI:** `-cve` (true), `-cve-online` (false), `-cve-cache` (""). `-list-checks` показывает стадию.
- **Красная линия приватности:** онлайн-запрос содержит только `(product, version)` (NVD: `cpeName=cpe:2.3:a:<vendor>:<product>:<version>:<update>:*…`, OSV: `{"package":{…},"version":…}`), User-Agent фиксированный; тест `TestOnlineSendsOnlyProductVersion` проверяет весь дамп запросов (URL, заголовки, тело) на отсутствие хоста, порта, пути, IP, значений cookie/заголовков цели.
- **Тесты (+35):** `internal/cve` (27: разбор/сравнение версий и границы диапазонов, OpenSSH `9.2p1`, пересчёт каждого балла каталога по вектору, целостность каталога, шкала severity, Collect из services/находок, пропуск неизвестных версий, дедупликация, онлайн-мок NVD+OSV, отсутствие утечек, кэш и TTL, откат при HTTP 500/таймауте/недоступном сервере, редиректы не выполняются), `internal/orchestrator/step6_test.go` (5: `Server: nginx/1.18.0` → potential CVE с реальным CVSS; `Server: nginx` → 0 CVE-находок + Limitation; стадия выключена; откат онлайн → partial; онлайн-запрос без адреса цели), `cmd/audit/step6_test.go` (3: флаги, JSON/MD/HTML со ссылкой на NVD и вектором).
- **Итог проверки:** `gofmt -l .` — пусто; `go vet ./...` — чисто; `go test -v -race -count=1 ./...` — 156 тестов PASS (+2 подтеста), 0 FAIL (9 пакетов ok); `go build -o bin/audit ./cmd/audit` — успешно.
- **Ограничения:** каталог неполон (отсутствие CVE в отчёте не означает отсутствия уязвимостей); версии из баннеров не учитывают бэкпорт дистрибутивов; онлайн-режим при отсутствии сети откатывается на каталог.

## Подэтап 6.1: `-ca-file`, персональные порты в CSV, адаптивный backoff при HTTP 429

Все проверки — только на локальных моках (`httptest`, временные CA/сертификаты, генерируемые в тестах через `crypto/x509`).

- **`-ca-file`:** `checks.LoadCAPool(path)` (`internal/checks/ca.go`) — системные корни + `AppendCertsFromPEM`; нет файла / нет корректных сертификатов → ошибка. CLI: ошибка в stderr, код 2, скан не стартует. Поля `RootCAs *x509.CertPool` и `CAFile` добавлены в `orchestrator.Config` и `checks.Config`; пул используется в `tls_audit` (`leaf.Verify` и TLS-клиенты), `http_baseline`, `http_security`, `http_fetch` (`auth_audit`, `exposure_audit`) и TLS-пробе `tcp_banner`.
- **Персональные порты CSV:** `internal/targets/loader.go` читает `ports`, `http_port`, `https_port`, `extra_port`/`extra_ports` (только при заголовке, регистр не важен). Правило: без `-ports` → `AllowedPorts` = порт URL + порты строки; при явном `-ports` → порт URL + (порты строки ∩ `-ports`); строка без портов → прежнее поведение. Новое поле `model.Target.HTTPSPort`. `tls_audit` для http-цели выбирает HTTPS-порт: `https_port` (если разрешён) → 443 (если разрешён) → дополнительные разрешённые порты (≤ 2); соединения по `target.Host` с `SNI = target.Host`. `tcp_banner` и `scope` уже используют `target.Host` (имя), проверено.
- **HTTP 429:** `ratelimit.Limiter.Backoff(retryAfter)` (потокобезопасно): скорость ÷2, пол 0.25 req/s, не выше исходной и не выше 2 req/s; пауза `Retry-After` ≤ 30 с; лимитер без ограничений тоже соблюдает паузу. Разбор `Retry-After` (секунды/HTTP-date) и учёт в Limitation — `internal/checks/backoff.go`; вызовы в `http_baseline`, `http_security`, `http_fetch` (`auth_audit`, `exposure_audit`), `tls_audit`.
- **Тесты (+27):** `internal/checks/step61_test.go` (CA: без `-ca-file` — находка «не доверенный», с ним — 0 ложных, просроченный/несовпадение имени/чужой CA по-прежнему ловятся, `LoadCAPool`, HTTP-клиенты; 429 в `exposure_audit` с `Retry-After: 1` — пауза ≥ 1 с и снижение 2 → 1, в остальных модулях, без 429 — без backoff), `internal/checks/step61_ports_test.go` (`https_port`, неразрешённый порт не проверяется, SNI = имя цели), `internal/ratelimit/step61_test.go` (6), `internal/targets/step61_test.go` (6), `cmd/audit/step61_test.go` (3).
- **Итог проверки:** `gofmt -l .` — пусто; `go vet ./...` — чисто; `go test -v -race -count=1 ./...` — 183 PASS (+2 подтеста), 0 FAIL; `go build -o bin/audit ./cmd/audit` — успешно.

> **Устарело (см. Шаг 10 и Шаг 9):** описание дедупликации «по портам» ниже заменено единым правилом — одна находка на (CVE, product, version) с перечислением портов.

## Шаг 6.2: 6 правок по независимому ревью `internal/cve` (PR #4)

1. **P1 — свидетельства по портам** (`products.go`, `analyze.go`): `Collect` дедуплицирует кандидатов по (product, version, port); находки — по (CVE, product, version, port). nginx/1.18.0 на 80 и 8443 → две находки со своими `Finding.Port`, ID и Evidence. Онлайн-запрос NVD/OSV по (product, version) — один раз за анализ (memo) + дисковый кэш.
2. **P1 — неполные версии** (`version.go`): `Version.Given` (сколько компонентов указано), `Precise` (ожидаемая точность: 2 компонента у OpenSSH/IIS/ASP.NET MVC/Django/PostgreSQL ≥ 10, иначе 3), `MatchBranch` → `BranchAll`/`BranchAmbiguous`/`BranchNone`. «1.20» — ветка 1.20.x, а не 1.20.0: 1.20 vs <1.20.1 → без вывода + Limitation; 1.18 vs <1.20.1 → находка с пометкой «диапазон покрывает всю ветку». Версия отображается как указана.
3. **P1 — неточные компоненты в Limitations** (`Collect` → `Collected{Cands, Unknown, Imprecise, Unrecognized}`): службы без версии, неполные версии (`nginx 1.20 (порт 80/http)`), нераспознанные (`nginx «1»`, `PHP «7»`), версии вне покрытия (`«vsFTPd 3.0.5»`) — из services, заголовков и находок.
4. **P2 — пре-релизы и OSV** (`online.go`): `osvVersion` передаёт версию только если её можно нормализовать точно; `1.2.3-rc1`, `4.2rc1`, `2.0.3+local` → онлайн-запрос не выполняется, Limitation с причиной; `lookup` дополнительно отвергает пре-релиз (`errPrerelease`). Неполные версии в онлайн тоже не уходят.
5. **P2 — строгий CVSS** (`cvss.go`): повтор метрики, неизвестная метрика, недопустимое значение, пустой сегмент, отсутствие любой из 8 базовых метрик → ошибка. Временные/контекстные метрики (E, RL, RC, CR/IR/AR, M*) допускаются с валидными значениями.
6. **P2 — пагинация NVD** (`online.go`): разбираются `totalResults`/`resultsPerPage`/`startIndex`; если записей больше, чем получено, — Limitation «обработана только первая страница (N из T записей)…». Лимит 15 сформулирован как «из полученных записей … показаны 15 с наибольшим CVSS». Пометки хранятся в кэше (`cacheItem.Notes`).

Регрессионные тесты — `internal/cve/step62_test.go` (по одному на правку); `analyze_test.go` обновлён под дедупликацию по порту. `CVSSSource`, тексты применимости и рекомендации проверены: для неполной версии в Evidence явно сказано, что вывод не зависит от недостающих компонентов.
- **Итог проверки:** см. Шаг 7 (общий прогон).

## Шаг 7: встроенный Web UI (`internal/web`)

- **Ядро не переписано**, добавлены точки расширения: `targets.LoadFromReader(r, name, pf)` (`LoadFromFile` вызывает его), `checks.Registry.Subset(names)` (+ флаг CLI `-checks`), `orchestrator.Config.Progress func(ProgressEvent)` (`target_start`/`module_start`/`module_done`/`target_done`; вызывается из разных горутин, на сканирование не влияет).
- `internal/web/addr.go` — `ValidateListenAddr`: `:8080`/`8080`/`localhost:8080` → `127.0.0.1:8080`; non-loopback без `-web-allow-remote` → ошибка (CLI: код 2).
- `internal/web/manager.go` — `RunManager`: один активный запуск (иначе 409), отмена через `CancelFunc`, `orchestrator.RunBatch` + `report.WriteTarget`/`WriteSummary` в `<-out>/runs/<run_id>/`, `run.json` (атомарная запись), история при старте (оборванные → `interrupted`), те же проверки: `rps<=0 || rps>2` → 400 (`EffectiveRPS`), `scope.ParsePortFilter`, `scope.ParseTarget` (только http/https, без userinfo), SSRF-guard (link-local/169.254.169.254, unspecified, multicast, имена metadata, адрес самого UI), `FilePath` с белыми списками и проверкой `filepath.Rel`. `-ca-file` — только из CLI (в UI — имя файла).
- `internal/web/server.go` — маршруты Go 1.22 ServeMux, middleware: заголовки безопасности + CSP, `Cache-Control: no-store` для API, `MaxBytesReader` (2 МиБ), обязательный `X-Audit-UI: 1` для POST, проверка Host при loopback, отказ по `..`/`%2e`/`%2f`/`%5c` до маршрутизации. JSON-тело с `DisallowUnknownFields` (`ca_file` → 400).
- `internal/web/static/{index.html,app.js,app.css}` — без CDN/библиотек; DOM только через `textContent` (данные отчётов недоверенные); ссылки на NVD только для `^CVE-\d{4}-\d{4,}$`.
- CLI: `-web`, `-web-allow-remote`, `-checks`; `http.Server` с таймаутами, остановка по SIGINT/SIGTERM с отменой активного запуска и записью частичных отчётов.
- Тесты: `internal/web/server_test.go` (11: привязка non-loopback, статика/заголовки/конфиг без пути CA, Host/CSRF, валидация 400 включая RPS>2 и ca_file, 413, полный цикл JSON → прогресс → 6 загрузок, multipart TXT/CSV и CSV в поле, 409, отмена, path traversal, история после перезапуска), `cmd/audit/step7_test.go` (2).
- **Итог проверки (Шаги 6.2 + 7):** `gofmt -l .` — пусто; `go vet ./...` — чисто; `go test -v -race -count=1 ./...` — 202 PASS (+2 подтеста), 0 FAIL (10 пакетов ok); `go build -o bin/audit ./cmd/audit` — успешно. Ручная проверка бинарника: `-web :18766` → 127.0.0.1, `GET /` 200, чужой Host → 403, `-web 0.0.0.0:8080` → код 2.
- **Репозиторий:** пока один репозиторий (Web UI — пакет `internal/web` поверх ядра); при переносе в GitVerse UI можно выделить отдельно, т.к. он зависит только от публичных API `orchestrator`/`report`/`targets`/`checks`.

## Шаг 8: продакшен-UI, сравнение запусков (Diff) и Docker

- **Diff** (`internal/web/diff.go`): `GET /api/diff?base=<run_id>&head=<run_id>`. Оба ID проверяются `runIDRe` (формат/traversal → 400; запуск не найден → 404; запуск ещё идёт → 409; нет `summary.json` → 404 с пояснением). Читает только сохранённые `summary.json` и `<slug>.json` из `<-out>/runs/<id>/` (новых запросов к целям нет). Цели: `added_targets/removed_targets/common_targets`. Находки ключуются по `ID + Module + Port + Title` (дубли внутри запуска схлопываются, остаётся более критичная): `new` (только в head), `resolved` (только в base), `unchanged` (в обоих; при смене критичности — `base_severity`). Счётчики `new_total/resolved_total/unchanged_total`, `base_/head_/delta_/new_/resolved_by_severity` (все 5 уровней), список по целям с деталями. Для добавленной цели все находки — new, для убранной — resolved.
- **UI-консоль** (`static/{index.html,app.css,app.js}`, полностью офлайн, без CDN/шрифтов): шапка (статус «Готов» / «Идёт скан N/M», активный `-ca-file`, «≤ 2 req/s», «+ Новый запуск», тема Тёмная/Светлая в `localStorage`), боковая навигация + история запусков (бейдж, дата, число целей, мини-счётчики C/H/M). Вкладки: **Новый запуск** (drag-and-drop .txt/.csv с именем/размером и очисткой, карточки модулей с описаниями + «Выбрать все» / «Только базовые» [http_baseline, tls_audit, http_security], RPS 0.25–2.0 + пресеты 0.5/1.0/2.0, порты, таймаут, тумблеры CVE офлайн/онлайн), **Обзор и результаты** (информативный пустой экран; шапка запуска, «Повторить запуск», экспорт summary HTML/MD/JSON + открыть в новой вкладке, прогресс-бар, KPI, SVG donut + бары через `createElementNS`, таблица целей с пилюлями модулей, просмотрщик находок с поиском и фильтрами, карточки с CVSS/CVE/Evidence + «Копировать», журнал событий и пропущенные строки), **Сравнение запусков (Diff)** (селекторы base/head, «Сравнить два последних», KPI Новых (+N)/Исправленных (−M)/Без изменений (K), дельты по критичности, фильтры, список по целям с цветной маркировкой). DOM строится только через `createElement/createElementNS/textContent`; тест `static_test.go` запрещает `innerHTML`/`eval`, инлайновые `style/on*`, внешние URL и экранированный закрывающий тег скрипта.
- **Повтор запуска** подставляет в форму URL целей и настройки прошлого запуска; персональные порты строк CSV (устарело — с Шага 10 входные данные сохраняются и воспроизводятся через `retry_of`) не восстанавливаются (нужно загрузить исходный файл).
- **Docker**: `Dockerfile` (multi-stage `golang:1.22-alpine` → `alpine:3.20`, `CGO_ENABLED=0 -trimpath -ldflags="-s -w"`, пользователь `audit`, `VOLUME /data`, `EXPOSE 8080`, HEALTHCHECK) и `.dockerignore`. `docker` на боксе отсутствует — образ не собирался; проверены эквивалентная команда сборки на go1.22.12 (`CGO_ENABLED=0 go build -trimpath -ldflags="-s -w"`, vet и тесты web/cve) и синтаксис Dockerfile вручную.
- Тесты: `diff_test.go` (3: невалидные ID/traversal → 400, 404 и «нет отчётов» → 404, точные счётчики на фикстурах, реальный diff двух запусков на одном httptest-моке со сменой поведения, 409 для активного запуска), `static_test.go` (1).
- **Итог проверки:** см. отчёт Шага 8 (gofmt/vet/test -race, сборка linux и darwin-arm64, smoke через curl и Node-прогон app.js со стабом DOM против реального сервера).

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
## Известные ограничения каркаса

- Реализованы `http_baseline`, `tcp_banner`, `tls_audit`, `http_security`, `auth_audit`, `exposure_audit` и `template_audit`. CVE/CVSS — стадия `cve_lookup` (Шаг 6); веб-UI — Шаг 7 (`-web`). Активный NTLM Type 1 намеренно не выполняется.
- Фильтр портов используется модулем `tcp_banner` (`Target.AllowedPorts`).
- Частота запросов жёстко ограничена: не более 2 req/s на хост (по умолчанию 2). Внешние сканеры не используются.
- IDN-хосты нужно указывать в punycode.

## Шаг 12: финальные правки перед сдачей

- `tls_audit`: убрана ложная находка «Промежуточный сертификат цепочки TLS вне срока действия» для цепочек, где лист просрочен, а промежуточный и корневой сертификаты действуют сейчас. Добавлен тест `TestTLSAuditExpiredLeafUnderValidIntermediateNoFalseChainFinding`.
- `http_baseline`: убрана устаревшая фраза «отдельный TLS-модуль (не реализован)».
- Сводный отчёт: подпись «Фильтр портов» перестала называть режим `url_only` и различает порты из URL и порты из списка целей. Тест `TestPortFilterText`.
- `zap_rules.go`: добавлен пассивный Mixed Content (img, audio, video, source), критичность low. Тест `TestZAPPassiveMixedContent`.
- Документация: добавлен LICENSE (MIT), переписаны README.md и docs/ARCHITECTURE.md.
