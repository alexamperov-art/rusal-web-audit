package checks

import (
	"context"
	"encoding/xml"
	"fmt"
	"os/exec"
	"time"

	"rusal-web-audit/internal/model"
)

// Подменяемые точки для тестов.
var nmapLookPath = exec.LookPath
var nmapRun = runNmap

type nmapXML struct {
	Hosts []struct {
		Ports []struct {
			PortID int    `xml:"portid,attr"`
			Proto  string `xml:"protocol,attr"`
			State  struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service struct {
				Name    string `xml:"name,attr"`
				Product string `xml:"product,attr"`
				Version string `xml:"version,attr"`
				Method  string `xml:"method,attr"`
			} `xml:"service"`
		} `xml:"ports>port"`
	} `xml:"host"`
}

// parseNmapXML разбирает вывод «nmap -oX» и возвращает открытые порты как ServiceInfo.
func parseNmapXML(data []byte) ([]model.ServiceInfo, error) {
	var doc nmapXML
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("не удалось разобрать XML nmap: %w", err)
	}
	var out []model.ServiceInfo
	for _, h := range doc.Hosts {
		for _, p := range h.Ports {
			if p.State.State != "open" {
				continue
			}
			ver := VersionUnknown
			if p.Service.Product != "" && p.Service.Version != "" {
				ver = p.Service.Product + " " + p.Service.Version
			}
			name := p.Service.Name
			if name == "" {
				name = "unknown"
			}
			basis := "nmap -sV: " + name
			if p.Service.Product != "" {
				basis += " " + p.Service.Product
				if p.Service.Version != "" {
					basis += " " + p.Service.Version
				}
			}
			if p.Service.Method != "" {
				basis += " (method=" + p.Service.Method + ")"
			}
			proto := p.Proto
			if proto == "" {
				proto = "tcp"
			}
			out = append(out, model.ServiceInfo{Port: p.PortID, Protocol: proto, Service: name, Version: ver, Basis: basis, State: "open"})
		}
	}
	return out, nil
}

// nmapArgs строит аргументы nmap: без DNS-разрешения (-n) и с собственным host-timeout,
// чтобы nmap завершался сам и успевал вывести XML до принудительного таймаута.
func nmapArgs(host string, ports []int, timeout time.Duration) []string {
	ht := int(timeout.Seconds()) - 2
	if ht < 1 {
		ht = 1
	}
	return []string{"-Pn", "-sT", "-sV", "-n", "--version-intensity", "2", "-T3", "--host-timeout", fmt.Sprintf("%ds", ht), "-p", joinPorts(ports), "-oX", "-", host}
}

// nmapReserve — запас времени до дедлайна модуля, который не отдаём nmap.
const nmapReserve = 3 * time.Second

// nmapBudget считает таймаут nmap: остаток дедлайна контекста минус запас 3 с;
// без дедлайна — min(45s, 3*cfg.Timeout). ok=false — времени недостаточно.
func nmapBudget(ctx context.Context, cfg Config) (time.Duration, bool) {
	if dl, has := ctx.Deadline(); has {
		rem := time.Until(dl) - nmapReserve
		if rem < 2*time.Second {
			return 0, false
		}
		return rem, true
	}
	d := 45 * time.Second
	if cfg.Timeout > 0 && 3*cfg.Timeout < d {
		d = 3 * cfg.Timeout
	}
	return d, true
}

func runNmap(ctx context.Context, bin, host string, ports []int, timeout time.Duration) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := nmapArgs(host, ports, timeout)
	out, err := exec.CommandContext(cctx, bin, args...).Output()
	if cctx.Err() != nil {
		return out, fmt.Errorf("nmap прерван по таймауту/отмене: %w", cctx.Err())
	}
	return out, err
}

// enrichWithNmap дополняет res.Services результатами nmap -sV строго по AllowedPorts.
// Возвращает список ограничений (пустой, если всё прошло успешно).
func enrichWithNmap(ctx context.Context, target model.Target, cfg Config, res *model.CheckResult) []string {
	bin, err := nmapLookPath("nmap")
	if err != nil {
		return []string{"-nmap включён, но nmap не найден в PATH; использованы результаты собственного TCP-сканера"}
	}
	ports := uniqueSortedPorts(target.AllowedPorts)
	timeout, ok := nmapBudget(ctx, cfg)
	if !ok {
		return []string{"nmap -sV пропущен: до таймаута модуля осталось слишком мало времени; использованы результаты собственного TCP-сканера"}
	}
	var lims []string
	data, err := nmapRun(ctx, bin, target.Host, ports, timeout)
	if err != nil && len(data) == 0 {
		return []string{"nmap -sV не выполнен: " + err.Error() + "; использованы результаты собственного TCP-сканера"}
	}
	if err != nil {
		lims = append(lims, "nmap -sV завершился с ошибкой ("+err.Error()+"), использованы частичные данные")
	}
	ns, perr := parseNmapXML(data)
	if perr != nil {
		return append(lims, perr.Error()+"; использованы результаты собственного TCP-сканера")
	}
	allowed := map[int]bool{}
	for _, p := range ports {
		allowed[p] = true
	}
	idx := map[int]int{}
	for i, s := range res.Services {
		idx[s.Port] = i
	}
	for _, n := range ns {
		if !allowed[n.Port] { // защита scope: игнорируем всё вне AllowedPorts
			continue
		}
		i, ok := idx[n.Port]
		if !ok {
			res.Services = append(res.Services, n)
			idx[n.Port] = len(res.Services) - 1
			continue
		}
		cur := &res.Services[i]
		better := false
		if (cur.Service == "unknown" || cur.Service == "tls") && n.Service != "unknown" {
			cur.Service = n.Service
			better = true
		}
		if (cur.Version == VersionUnknown || cur.Version == "") && n.Version != VersionUnknown {
			cur.Version = n.Version
			better = true
		}
		if better {
			cur.Basis += "; " + n.Basis
		}
	}
	return lims
}
