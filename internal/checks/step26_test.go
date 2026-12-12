package checks

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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

// writeFakeNmap создаёт в t.TempDir() shell-скрипт «nmap» и ставит каталог первым в PATH.
func writeFakeNmap(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "nmap")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

func TestRealNmapProcessReceivesFlagsAndPorts(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("нет /bin/sh")
	}
	ssh := startMock(t, []byte("SSH-2.0-OpenSSH_8.9p1\r\n"))
	argsFile := filepath.Join(t.TempDir(), "args.txt")
	writeFakeNmap(t, "echo \"$@\" > '"+argsFile+"'\n"+
		"cat <<'EOF'\n<nmaprun><host><ports><port protocol=\"tcp\" portid=\""+strconv.Itoa(ssh.port)+"\"><state state=\"open\"/><service name=\"ssh\" product=\"OpenSSH\" version=\"8.9p1\"/></port>"+
		"<port protocol=\"tcp\" portid=\"9\"><state state=\"open\"/><service name=\"discard\"/></port></ports></host></nmaprun>\nEOF\n")
	// реальные точки входа (подмену из других тестов сбрасываем)
	origLook, origRun := nmapLookPath, nmapRun
	defer func() { nmapLookPath, nmapRun = origLook, origRun }()
	nmapLookPath, nmapRun = exec.LookPath, runNmap

	res := TCPBanner{}.Run(context.Background(), tcpTarget(ssh.port), Config{Timeout: 2 * time.Second, UseNmap: true})
	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("скрипт nmap не был запущен: %v", err)
	}
	args := strings.Fields(string(raw))
	has := func(s string) bool {
		for _, a := range args {
			if a == s {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"-n", "-Pn", "-sT", "-sV", "--host-timeout", "-oX", "-", "127.0.0.1", strconv.Itoa(ssh.port)} {
		if !has(want) {
			t.Errorf("в аргументах нет %q: %v", want, args)
		}
	}
	if has("9") || has("-p9") {
		t.Errorf("порт вне AllowedPorts передан в nmap: %v", args)
	}
	for _, s := range res.Services {
		if s.Port == 9 {
			t.Error("служба вне AllowedPorts попала в результат")
		}
	}
	if _, ok := svcFor(res, ssh.port); !ok || res.Status != model.CheckOK {
		t.Errorf("служба ssh потеряна или статус не ok: %s %q %+v", res.Status, res.Limitation, res.Services)
	}
}

func TestRealNmapProcessKilledOnContextCancel(t *testing.T) {
	if _, err := exec.LookPath("sleep"); err != nil {
		t.Skip("нет sleep")
	}
	pidFile := filepath.Join(t.TempDir(), "pid")
	writeFakeNmap(t, "echo $$ > '"+pidFile+"'\nexec sleep 30\n")
	bin, err := exec.LookPath("nmap")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(400*time.Millisecond, cancel)
	start := time.Now()
	_, rerr := runNmap(ctx, bin, "127.0.0.1", []int{22}, 30*time.Second)
	if rerr == nil {
		t.Fatal("ожидали ошибку отмены")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("процесс nmap не завершился при отмене ctx: %v", d)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("pid не записан: %v", err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	if pid <= 0 {
		t.Fatalf("плохой pid %q", raw)
	}
	if err := syscall.Kill(pid, 0); err == nil {
		t.Errorf("процесс %d всё ещё жив после отмены", pid)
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
