// Package web — встроенный Web UI сканера (только стандартная библиотека, ресурсы через go:embed).
// UI работает поверх существующих оркестратора (orchestrator.RunBatch) и генератора отчётов
// (report.WriteTarget/WriteSummary) и не дублирует логику сканирования.
package web

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ValidateListenAddr нормализует адрес -web и проверяет, что он loopback.
//
//	":8080", "8080", "localhost:8080" → "127.0.0.1:8080"
//	"0.0.0.0:8080", "192.168.1.10:8080", "[::]:8080", имя хоста ≠ localhost → ошибка без allowRemote
//
// Отказ по умолчанию: интерфейс запускает сетевое сканирование, поэтому без явного -web-allow-remote
// он доступен только с этой машины.
func ValidateListenAddr(addr string, allowRemote bool) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", fmt.Errorf("пустой адрес -web")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		if _, e := strconv.Atoi(addr); e != nil {
			return "", fmt.Errorf("некорректный адрес -web %q: ожидается host:port или :port", addr)
		}
		host, port = "", addr
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 0 || p > 65535 {
		return "", fmt.Errorf("некорректный порт в -web: %q", port)
	}
	switch strings.ToLower(host) {
	case "", "localhost":
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		if !allowRemote {
			return "", fmt.Errorf("адрес -web %q не является loopback; укажите 127.0.0.1/::1 или добавьте -web-allow-remote", host)
		}
		return net.JoinHostPort(host, port), nil
	}
	if !ip.IsLoopback() && !allowRemote {
		return "", fmt.Errorf("адрес -web %s не loopback (доступен из сети); для этого нужен явный флаг -web-allow-remote", ip)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// isLoopbackHost — loopback-имя/адрес (для проверки заголовка Host и защиты от DNS rebinding).
func isLoopbackHost(h string) bool {
	h = strings.Trim(strings.ToLower(h), "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
