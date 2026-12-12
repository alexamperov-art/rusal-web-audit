package web

import (
	"net/http"
	"strings"
	"testing"
)

const testToken = "s3cr3t-token-0123456789"

func (e *env) get(path string, hdr map[string]string) (*http.Response, string) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b := new(strings.Builder)
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp, b.String()
}

// BUG-03: ValidateAuth — при доступе из сети токен обязателен и не короток.
func TestValidateAuth(t *testing.T) {
	if ValidateAuth(true, "") == nil {
		t.Error("allowRemote без токена должен отклоняться")
	}
	if ValidateAuth(true, "short") == nil || ValidateAuth(false, "short") == nil {
		t.Error("короткий токен должен отклоняться")
	}
	if err := ValidateAuth(true, testToken); err != nil {
		t.Error(err)
	}
	if err := ValidateAuth(false, ""); err != nil {
		t.Error("loopback без токена допустим:", err)
	}
}

func TestTokenRequiredForAllRoutesExceptHealthz(t *testing.T) {
	e := newEnv(t, "", ServerOptions{AllowRemote: true, Token: testToken})
	for _, p := range []string{"/", "/api/config", "/api/runs", "/api/diff", "/static/app.js", "/api/runs/x/files/summary.json"} {
		resp, _ := e.get(p, nil)
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s без токена: %d", p, resp.StatusCode)
		}
		resp, _ = e.get(p, map[string]string{"Authorization": "Bearer wrong-token-0123456789"})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s с неверным токеном: %d", p, resp.StatusCode)
		}
	}
	resp, body := e.get("/healthz", nil)
	if resp.StatusCode != 200 || strings.TrimSpace(body) != "ok" {
		t.Errorf("/healthz: %d %q", resp.StatusCode, body)
	}
	resp, _ = e.get("/api/config", map[string]string{"Authorization": "Bearer " + testToken})
	if resp.StatusCode != 200 {
		t.Errorf("Bearer: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/config", nil)
	req.SetBasicAuth("anyone", testToken)
	r2, err := http.DefaultClient.Do(req)
	if err != nil || r2.StatusCode != 200 {
		t.Errorf("Basic: %v %v", err, r2)
	}
	// POST без токена отклоняется ещё до проверки X-Audit-UI
	r3, _ := e.do(http.MethodPost, "/api/runs", strings.NewReader("{}"), "application/json")
	if r3.StatusCode != http.StatusUnauthorized {
		t.Errorf("POST без токена: %d", r3.StatusCode)
	}
}

// Доступ из сети без токена (в обход ValidateAuth) не обслуживается — fail closed.
func TestRemoteWithoutTokenFailsClosed(t *testing.T) {
	e := newEnv(t, "", ServerOptions{AllowRemote: true})
	resp, _ := e.get("/api/config", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("remote без токена: %d", resp.StatusCode)
	}
	if resp, _ := e.get("/healthz", nil); resp.StatusCode != 200 {
		t.Errorf("/healthz: %d", resp.StatusCode)
	}
}
