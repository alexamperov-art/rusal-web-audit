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
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"time"

	"rusal-web-audit/internal/checks"
	"rusal-web-audit/internal/cve"
	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/orchestrator"
	"rusal-web-audit/internal/report"
	"rusal-web-audit/internal/scope"
	"rusal-web-audit/internal/targets"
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
	)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	reg := checks.DefaultRegistry()
	if *listFlag {
		fmt.Println("Зарегистрированные модули проверок:")
		for _, n := range reg.Names() {
			fmt.Println("  -", n)
		}
		fmt.Println("Стадии пост-обработки:")
		fmt.Println("  -", cve.Module, "(включена по умолчанию, флаг -cve)")
		return 0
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
	if *rpsFlag <= 0 || *rpsFlag > orchestrator.MaxRPS {
		fmt.Fprintln(os.Stderr, "ошибка: -rps должен быть в диапазоне (0, 2]")
		return 2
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	cfg := orchestrator.Config{
		Registry:       reg,
		RequestTimeout: *timeoutFlag,
		ModuleTimeout:  3 * *timeoutFlag,
		RPS:            *rpsFlag,
		Concurrency:    *concFlag,
		PortFilter:     pf,
		Logf:           logf,
		CVE:            cve.Options{Enabled: *cveFlag, Online: *cveFlag && *cveOnline, CachePath: *cveCache},
	}
	if *cveOnline && !*cveFlag {
		logf("предупреждение: -cve-online игнорируется, так как -cve=false")
	}
	if *cveCache != "" && !(*cveFlag && *cveOnline) {
		logf("предупреждение: -cve-cache используется только вместе с -cve-online")
	}
	reports, summary := orchestrator.RunBatch(ctx, tl, source, cfg)
	if ctx.Err() != nil {
		fmt.Fprintln(os.Stderr, "прервано пользователем; частичные отчёты будут сохранены")
	}

	for _, r := range reports {
		paths, err := report.WriteTarget(*outFlag, r)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ошибка записи отчёта:", err)
			return 1
		}
		logf("[отчёт] %s -> %v", r.Target.NormalizedURL, paths)
	}
	if batch {
		for _, le := range loadErrs {
			summary.Limitations = append(summary.Limitations, "строка пропущена при загрузке: "+le.String())
		}
		paths, err := report.WriteSummary(*outFlag, summary)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ошибка записи сводного отчёта:", err)
			return 1
		}
		logf("[сводка] %v", paths)
		fmt.Printf("Готово: целей %d, просканировано %d, не удалось %d. Сводка: %s/summary.html\n",
			summary.TotalTargets, summary.SucceededTargets, summary.FailedTargets, *outFlag)
	} else {
		r := reports[0]
		fmt.Printf("Готово: %s — статус %s, находок %d. Отчёты в %s\n", r.Target.NormalizedURL, r.Status, len(r.Findings), *outFlag)
	}

	switch {
	case ctx.Err() != nil:
		return 130
	case summary.FailedTargets == summary.TotalTargets:
		return 4
	case summary.FailedTargets > 0:
		return 5
	}
	return 0
}
