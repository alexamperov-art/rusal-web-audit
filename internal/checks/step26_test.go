package checks

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
)

func TestTCPBannerNoHeadOnExtraPortsWhenTargetHasPath(t *testing.T) {
	targetMock := startReqMock(t)
	otherMock := startReqMock(t)
	tg := model.Target{
		RawURL: "x", NormalizedURL: fmt.Sprintf("http://127.0.0.1:%d/team-03/app1", targetMock.port),
		Scheme: "http", Host: "127.0.0.1", TargetPort: targetMock.port, AllowedPorts: []int{targetMock.port, otherMock.port},
	}
	res := TCPBanner{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second})
	if line, _ := targetMock.got(); line != "HEAD /team-03/app1 HTTP/1.1" {
		t.Errorf("на порту цели HEAD должен идти с путём цели: %q", line)
	}
	if line, host := otherMock.got(); line != "" || host != "" {
		t.Errorf("на доп. порту при ограничении пути HEAD отправляться не должен: %q", line)
	}
	if !strings.Contains(res.Limitation, "HTTP-зонд на дополнительных портах пропущен из-за ограничения пути цели") {
		t.Errorf("нет пояснения в Limitation: %q", res.Limitation)
	}
	if _, ok := svcFor(res, otherMock.port); !ok {
		t.Error("доп. порт всё равно должен быть проверен (TCP connect)")
	}
}

func TestTCPBannerHeadOnExtraPortsWithRootPath(t *testing.T) {
	targetMock := startReqMock(t)
	otherMock := startReqMock(t)
	tg := model.Target{
		RawURL: "x", NormalizedURL: fmt.Sprintf("http://127.0.0.1:%d/", targetMock.port),
		Scheme: "http", Host: "127.0.0.1", TargetPort: targetMock.port, AllowedPorts: []int{targetMock.port, otherMock.port},
	}
	res := TCPBanner{}.Run(context.Background(), tg, Config{Timeout: 3 * time.Second})
	if line, _ := otherMock.got(); line != "HEAD / HTTP/1.1" {
		t.Errorf("при корневом пути HEAD / на доп. порту должен работать: %q", line)
	}
	if strings.Contains(res.Limitation, "HTTP-зонд на дополнительных портах пропущен") {
		t.Errorf("лишнее ограничение: %q", res.Limitation)
	}
}

func TestFindingPortSetByModules(t *testing.T) {
	ssh := startMock(t, []byte("SSH-2.0-OpenSSH_8.9p1\r\n"))
	res := TCPBanner{}.Run(context.Background(), tcpTarget(ssh.port), Config{Timeout: 2 * time.Second})
	if len(res.Findings) == 0 {
		t.Fatal("нет находок")
	}
	for _, f := range res.Findings {
		if f.Port != ssh.port {
			t.Errorf("Port=%d, ожидали %d: %s", f.Port, ssh.port, f.Title)
		}
	}
}
