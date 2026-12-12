// Команда audit — CLI автоматизированного сканера безопасности веб-сервисов.
//
// Коды возврата:
//
//	0 — успех (все цели просканированы, возможно с ограничениями)
//	1 — внутренняя ошибка (например, не удалось записать отчёты)
//	2 — неверные аргументы командной строки
//	3 — ошибка загрузки целей (файл нечитаем / нет валидных URL)
//	4 — ни одна цель не была просканирована
//	5 — часть целей не просканирована (отчёты сформированы)
//	130 — прервано пользователем
//
// Режим Web UI: -web 127.0.0.1:8080 (":8080" и адрес без хоста привязываются к 127.0.0.1;
// non-loopback адреса, например 0.0.0.0, требуют явного -web-allow-remote). История и отчёты — в -out/runs/<run_id>/.
package main

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"rusal-web-audit/internal/checks"
	"rusal-web-audit/internal/cve"
	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/orchestrator"
	"rusal-web-audit/internal/report"
	"rusal-web-audit/internal/scope"
	"rusal-web-audit/internal/targets"
	"rusal-web-audit/internal/web"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	var (
		urlFlag     = fs.String("url", "", "один проверяемый URL (http:// или https://)")
		targetsFlag = fs.String("targets", "", "файл со списком URL (.txt — по одному на строку; .csv — колонка url или первая колонка)")
		portsFlag   = fs.String("ports", "", "фильтр портов, например \"80,443,8080\" или \"8000-8010,443\"; пусто = только порт из URL")
		outFlag     = fs.String("out", "./reports", "каталог для отчётов")
		rpsFlag     = fs.Float64("rps", orchestrator.DefaultRPS, "лимит запросов в секунду на хост (общий для всех целей и модулей хоста; от >0 до 2, жёсткий потолок 2)")
		timeoutFlag = fs.Duration("timeout", 10*time.Second, "таймаут одного запроса (таймаут модуля = 3x)")
		concFlag    = fs.Int("concurrency", 3, "сколько целей сканировать одновременно")
		listFlag    = fs.Bool("list-checks", false, "показать зарегистрированные модули и выйти")
		cveFlag     = fs.Bool("cve", true, "стадия cve_lookup: сопоставление найденных (product, version) с CVE и CVSS v3.1 (встроенный оффлайн-каталог; без версии вывод не делается)")
		cveOnline   = fs.Bool("cve-online", false, "дополнительно запрашивать NVD/OSV.dev; наружу уходит ТОЛЬКО (product, version), никаких URL/IP/доменов целей; при ошибке — откат на оффлайн-каталог")
		cveCache    = fs.String("cve-cache", "", "файл локального кэша онлайн-ответов CVE (используется только с -cve-online)")
		caFile      = fs.String("ca-file", "", "PEM-файл с дополнительными доверенными корневыми/промежуточными CA (добавляются к системным корням) для проверки TLS-сертификатов")
		checksFlag  = fs.String("checks", "", "модули через запятую (например «http_baseline,tls_audit»); пусто = все (см. -list-checks)")
		webFlag     = fs.String("web", "", "запустить встроенный Web UI на адресе, например 127.0.0.1:8080 («:8080» = 127.0.0.1:8080); пусто = обычный CLI-режим")
		webToken    = fs.String("web-token", "", "токен доступа к Web UI (Bearer или пароль Basic); обязателен с -web-allow-remote, не короче 16 символов; лучше передавать через переменную окружения AUDIT_WEB_TOKEN (флаг виден в списке процессов)")
		tplDir      = fs.String("templates-dir", "", "каталог с дополнительными пользовательскими JSON-шаблонами модуля template_audit (*.json; только GET/HEAD, пути внутри префикса цели); ошибка в шаблоне — код 2")
		webRemote   = fs.Bool("web-allow-remote", false, "разрешить -web на non-loopback адресе (0.0.0.0, IP сети); по умолчанию запрещено")
	)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	reg := checks.DefaultRegistry()
	tpl, err := checks.NewTemplateAudit(*tplDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка в -templates-dir:", err)
		return 2
	}
	reg.Replace(tpl)
	fullReg := reg
	if *listFlag {
		fmt.Println("Зарегистрированные модули проверок:")
		for _, n := range reg.Names() {
			fmt.Println("  -", n)
		}
		fmt.Printf("Шаблоны template_audit (%d):\n", len(tpl.Templates()))
		for _, t := range tpl.Templates() {
			fmt.Printf("  - %s [%s/%s] %s %v\n", t.ID, t.Category, t.Severity, t.Method, t.Paths)
		}
		fmt.Println("Стадии пост-обработки:")
		fmt.Println("  -", cve.Module, "(включена по умолчанию, флаг -cve)")
		return 0
	}

	var checkNames []string
	for _, c := range strings.Split(*checksFlag, ",") {
		if c = strings.TrimSpace(c); c != "" {
			checkNames = append(checkNames, c)
		}
	}
	sub, err := reg.Subset(checkNames)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка в -checks:", err)
		return 2
	}
	if len(checkNames) > 0 {
		reg = sub
	}

	if *webFlag != "" {
		token := *webToken
		if token == "" {
			token = os.Getenv("AUDIT_WEB_TOKEN")
		}
		return runWeb(webParams{registry: fullReg, addr: *webFlag, allowRemote: *webRemote, token: token, out: *outFlag, timeout: *timeoutFlag,
			concurrency: *concFlag, caFile: *caFile, cveCache: *cveCache, checks: checkNames,
			hasTargets: *urlFlag != "" || *targetsFlag != ""})
	}
	if *webRemote {
		fmt.Fprintln(os.Stderr, "предупреждение: -web-allow-remote действует только вместе с -web")
	}

	if (*urlFlag == "") == (*targetsFlag == "") {
		fmt.Fprintln(os.Stderr, "ошибка: укажите ровно один из флагов -url или -targets")
		fs.Usage()
		return 2
	}
	if *concFlag < 1 || *timeoutFlag <= 0 {
		fmt.Fprintln(os.Stderr, "ошибка: -concurrency должен быть >= 1, -timeout > 0")
		return 2
	}
	if err := orchestrator.ValidateRPS(*rpsFlag); err != nil {
		fmt.Fprintln(os.Stderr, "ошибка: -rps:", err)
		return 2
	}
	var rootCAs *x509.CertPool
	if *caFile != "" {
		pool, _, err := checks.LoadCAPool(*caFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ошибка в -ca-file:", err)
			return 2
		}
		rootCAs = pool
	}

	pf, err := scope.ParsePortFilter(*portsFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка в -ports:", err)
		return 2
	}

	logger := log.New(os.Stderr, "", log.Ltime)
	logf := func(format string, a ...any) { logger.Printf(format, a...) }

	var tl []model.Target
	var loadErrs []targets.LoadError
	batch := *targetsFlag != ""
	source := ""
	if batch {
		source = *targetsFlag
		tl, loadErrs, err = targets.LoadFromFile(*targetsFlag, pf)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ошибка:", err)
			return 3
		}
		for _, le := range loadErrs {
			logf("[пропуск] %s", le.String())
		}
		if len(tl) == 0 {
			fmt.Fprintln(os.Stderr, "ошибка: в файле нет ни одного корректного URL")
			return 3
		}
		logf("[загрузка] %s: валидных целей %d, ошибок %d", source, len(tl), len(loadErrs))
	} else {
		t, err := scope.ParseTarget(*urlFlag, pf)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ошибка в -url:", err)
			return 2
		}
		tl = []model.Target{t}
	}

	// SIGINT и SIGTERM: останавливаем сканирование и сохраняем частичные отчёты; повторный сигнал завершает процесс сразу.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop() // возвращает стандартное поведение сигналов: второй Ctrl+C/SIGTERM убивает процесс
	}()

	cfg := orchestrator.Config{
		Registry:       reg,
		RequestTimeout: *timeoutFlag,
		ModuleTimeout:  3 * *timeoutFlag,
		RPS:            *rpsFlag,
		Concurrency:    *concFlag,
		PortFilter:     pf,
		Logf:           logf,
		CVE:            cve.Options{Enabled: *cveFlag, Online: *cveFlag && *cveOnline, CachePath: *cveCache},
		RootCAs:        rootCAs,
		CAFile:         *caFile,
	}
	if *cveOnline && !*cveFlag {
		logf("предупреждение: -cve-online игнорируется, так как -cve=false")
	}
	if *cveCache != "" && !(*cveFlag && *cveOnline) {
		logf("предупреждение: -cve-cache используется только вместе с -cve-online")
	}
	// Инкрементальное сохранение: готовый отчёт цели сразу на диске (не теряется при аварийном завершении).
	cfg.OnReport = func(r model.TargetReport) {
		if _, err := report.WriteTarget(*outFlag, r); err != nil {
			logf("[отчёт] %s: не удалось сохранить сразу после проверки: %v (повтор при финальной записи)", r.Target.NormalizedURL, err)
		}
	}
	reports, summary := orchestrator.RunBatch(ctx, tl, source, cfg)
	if ctx.Err() != nil {
		fmt.Fprintln(os.Stderr, "прервано сигналом; частичные отчёты будут сохранены (повторный сигнал — немедленный выход)")
		summary.Limitations = append(summary.Limitations, "запуск прерван сигналом (SIGINT/SIGTERM) — результаты частичные")
	}
	if batch {
		for _, le := range loadErrs {
			summary.Limitations = append(summary.Limitations, "строка пропущена при загрузке: "+le.String())
		}
	}
	// Ошибка записи одного отчёта не останавливает запись остальных отчётов и сводки; ошибки собираются и дают код 1.
	werrs := report.WriteBatch(*outFlag, reports, &summary, batch, logf)
	for _, e := range werrs {
		fmt.Fprintln(os.Stderr, "ошибка записи:", e)
	}
	if batch {
		fmt.Printf("Готово: целей %d, просканировано %d, не удалось %d. Сводка: %s/summary.html\n",
			summary.TotalTargets, summary.SucceededTargets, summary.FailedTargets, *outFlag)
	} else {
		r := reports[0]
		fmt.Printf("Готово: %s — статус %s, находок %d. Отчёты в %s\n", r.Target.NormalizedURL, r.Status, len(r.Findings), *outFlag)
	}

	switch {
	case len(werrs) > 0:
		return 1
	case ctx.Err() != nil:
		return 130
	case summary.FailedTargets == summary.TotalTargets:
		return 4
	case summary.FailedTargets > 0:
		return 5
	}
	return 0
}

type webParams struct {
	registry    *checks.Registry
	addr        string
	allowRemote bool
	token       string
	out         string
	timeout     time.Duration
	concurrency int
	caFile      string
	cveCache    string
	checks      []string
	hasTargets  bool
}

// runWeb запускает Web UI поверх того же оркестратора и генератора отчётов.
// -ca-file читается только здесь, из флага CLI; браузер путь к файлу на сервере не передаёт.
func runWeb(p webParams) int {
	addr, err := web.ValidateListenAddr(p.addr, p.allowRemote)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка в -web:", err)
		return 2
	}
	if err := web.ValidateAuth(p.allowRemote, p.token); err != nil {
		fmt.Fprintln(os.Stderr, "ошибка в -web-token:", err)
		return 2
	}
	if p.hasTargets {
		fmt.Fprintln(os.Stderr, "ошибка: в режиме -web цели задаются через интерфейс; не указывайте -url/-targets")
		return 2
	}
	if p.concurrency < 1 || p.timeout <= 0 {
		fmt.Fprintln(os.Stderr, "ошибка: -concurrency должен быть >= 1, -timeout > 0")
		return 2
	}
	var rootCAs *x509.CertPool
	if p.caFile != "" {
		pool, _, err := checks.LoadCAPool(p.caFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ошибка в -ca-file:", err)
			return 2
		}
		rootCAs = pool
	}
	logger := log.New(os.Stderr, "", log.Ltime)
	logf := func(format string, a ...any) { logger.Printf(format, a...) }
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка: не удалось открыть", addr+":", err)
		return 1
	}
	mgr, err := web.NewRunManager(web.ManagerOptions{
		OutDir: p.out, Registry: p.registry, DefaultChecks: p.checks, RootCAs: rootCAs, CAFile: p.caFile,
		RequestTimeout: p.timeout, Concurrency: p.concurrency,
		CVE:      cve.Options{CachePath: p.cveCache},
		SelfAddr: ln.Addr().String(), Logf: logf,
	})
	if err != nil {
		ln.Close()
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		return 1
	}
	srv := &http.Server{
		Handler:           web.NewHandler(mgr, web.ServerOptions{AllowRemote: p.allowRemote, Token: p.token}),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	fmt.Printf("Web UI: http://%s/  (отчёты и история: %s/runs; Ctrl+C — остановка)\n", ln.Addr().String(), p.out)
	if p.allowRemote {
		logf("Web UI доступен из сети (-web-allow-remote): все маршруты, кроме /healthz, требуют токен; используйте HTTPS-прокси или VPN — токен по HTTP передаётся открытым текстом")
	}
	select {
	case <-ctx.Done():
	case err := <-errc:
		if err != nil && err != http.ErrServerClosed {
			fmt.Fprintln(os.Stderr, "ошибка Web UI:", err)
			return 1
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mgr.Shutdown(sctx) // отменяет активный запуск и ждёт записи частичных отчётов
	_ = srv.Shutdown(sctx)
	fmt.Println("Web UI остановлен")
	return 0
}
