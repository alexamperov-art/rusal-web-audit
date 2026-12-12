package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
)

func allowedPortsOf(t *testing.T, e *env, r runResp) []int {
	t.Helper()
	_, rb := e.do(http.MethodGet, "/api/runs/"+r.ID+"/files/"+r.Targets[0].Slug+".json", nil, "")
	var rep model.TargetReport
	if err := json.Unmarshal(rb, &rep); err != nil {
		t.Fatal(err)
	}
	p := append([]int(nil), rep.Target.AllowedPorts...)
	sort.Ints(p)
	return p
}

// BUG-12: «Повторить запуск» воспроизводит CSV с персональными портами (extra_port) через retry_of — без повторной загрузки файла.
func TestRetryReproducesCSVPersonalPorts(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer web.Close()
	httpPort, extraPort := portOf(t, web.Listener.Addr().String()), sshBannerServer(t)
	csv := fmt.Sprintf("url,http_port,extra_port\nhttp://127.0.0.1:%d,%d,%d\n", httpPort, httpPort, extraPort)
	e := newEnv(t, "", ServerOptions{})
	_, _, first := runPortsCase(t, e, csv, "")
	if !first.Params.HasInput {
		t.Fatal("входные данные запуска не сохранены (has_input=false)")
	}
	want := allowedPortsOf(t, e, first)
	hasExtra := false
	for _, p := range want {
		if p == extraPort {
			hasExtra = true
		}
	}
	if !hasExtra {
		t.Fatalf("исходный запуск не содержит extra_port %d: %v", extraPort, want)
	}
	// повтор: только retry_of и параметры, без urls/файла
	resp, b := e.postJSON(map[string]any{"retry_of": first.ID, "checks": []string{"tcp_banner"}, "cve": false, "rps": 2, "module_timeout_sec": 60})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("retry: %d %s", resp.StatusCode, b)
	}
	second := e.waitFinal(decodeRun(t, b).ID, 90*time.Second)
	got := allowedPortsOf(t, e, second)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("порты повторного запуска %v, ожидались %v", got, want)
	}
	if second.Params.RetryOf != first.ID {
		t.Errorf("retry_of не записан: %q", second.Params.RetryOf)
	}
	// несуществующий/недопустимый/без входных данных
	for _, id := range []string{"20990101-000000-deadbeef", "../x"} {
		resp, _ := e.postJSON(map[string]any{"retry_of": id})
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("retry_of=%q: %d, ожидали 400", id, resp.StatusCode)
		}
	}
	// сохранённые входные данные не отдаются через API файлов
	if r, _ := e.do(http.MethodGet, "/api/runs/"+first.ID+"/files/input_file.bin", nil, ""); r.StatusCode == http.StatusOK {
		t.Error("input_file.bin не должен отдаваться")
	}
}
