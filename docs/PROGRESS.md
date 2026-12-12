# Журнал выполнения (PROGRESS)

Проект: `/workspace/rusal-web-audit`. Время — Asia/Krasnoyarsk (UTC+7), 12.12.2026.

> **Примечание.** Записи Шагов 1–2 ниже — исторические: поведение `SameHost` для редиректов, `-rps` «на цель», FTP `confirmed` и таймаут nmap `max(60s, 6×timeout)` обновлено начиная с Шага 2.5 (редиректы — `scope.AllowRedirect`, RPS — на хост, FTP — `potential`, nmap — бюджет дедлайна). Актуальное состояние — в HANDOFF.md.

## Шаги

| # | Шаг | Результат |
|---|---|---|
| 1 | Проверка окружения: `go version` | go1.27.3 linux/amd64, `go` в PATH (/usr/local/bin/go) |
| 2 | `go.mod` | `module rusal-web-audit`, `go 1.27`, внешних зависимостей нет |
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

## Известные ограничения каркаса

- Реализованы `http_baseline`, `tcp_banner`, `tls_audit` и `http_security`. Нет auth/NTLM, путей, CVE/CVSS, веб-UI — см. HANDOFF.
- Фильтр портов используется модулем `tcp_banner` (`Target.AllowedPorts`).
- IDN-хосты нужно указывать в punycode.
