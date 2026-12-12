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
		rpsFlag     = fs.Float64("rps", 5, "лимит запросов в секунду на хост (общий для всех целей и модулей хоста; 0 — без лимита)")
		timeoutFlag = fs.Duration("timeout", 10*time.Second, "таймаут одного запроса (таймаут модуля = 3x)")
		concFlag    = fs.Int("concurrency", 3, "сколько целей сканировать одновременно")
		listFlag    = fs.Bool("list-checks", false, "показать зарегистрированные модули и выйти")
		nmapFlag    = fs.Bool("nmap", false, "обогатить определение служб через nmap -sV (если nmap есть в PATH); по умолчанию выключено")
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
		return 0
	}

	if (*urlFlag == "") == (*targetsFlag == "") {
		fmt.Fprintln(os.Stderr, "ошибка: укажите ровно один из флагов -url или -targets")
		fs.Usage()
		return 2
	}
	if *concFlag < 1 || *rpsFlag < 0 || *timeoutFlag <= 0 {
		fmt.Fprintln(os.Stderr, "ошибка: -concurrency должен быть >= 1, -rps >= 0, -timeout > 0")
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
		UseNmap:        *nmapFlag,
		Logf:           logf,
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
