package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
)

func runAuth(t *testing.T, rawURL string) model.CheckResult {
	t.Helper()
	return AuthAudit{}.Run(context.Background(), mustTarget(t, rawURL), Config{Timeout: 3 * time.Second})
}

func authFinding(t *testing.T, res model.CheckResult, sub string, sev model.Severity) *model.Finding {
	t.Helper()
	f := findTitle(res, sub)
	if f == nil {
		t.Fatalf("нет находки %q; есть: %s", sub, titles(res.Findings))
	}
	if f.Status != model.StatusConfirmed || f.Severity != sev || f.CVSSv31 != nil || f.Port == 0 || f.Module != "auth_audit" || f.Evidence == "" || f.Recommendation == "" {
		t.Errorf("находка %q: %+v", sub, *f)
	}
	return f
}

func challenge(values ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, v := range values {
			w.Header().Add("WWW-Authenticate", v)
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
}

func TestAuthAuditBasic(t *testing.T) {
	srv := httptest.NewServer(challenge("Basic realm=\"intranet\""))
	res := runAuth(t, srv.URL)
	srv.Close()
	f := authFinding(t, res, "Basic) поверх незашифрованного HTTP", model.SeverityHigh)
	if !strings.Contains(f.Evidence, "HTTP 401") || !strings.Contains(f.Evidence, "Basic realm") {
		t.Errorf("Evidence: %s", f.Evidence)
	}
	tls := httptest.NewTLSServer(challenge("Basic realm=\"intranet\""))
	res = runAuth(t, tls.URL)
	tls.Close()
	authFinding(t, res, "Обнаружена HTTP Basic-аутентификация", model.SeverityInfo)
	if findTitle(res, "незашифрованного") != nil {
		t.Error("HTTPS не должен давать находку о незашифрованном канале")
	}
	if res.Status != model.CheckPartial || !strings.Contains(res.Limitation, "tls_audit") {
		t.Errorf("TLS fallback: %s %q", res.Status, res.Limitation)
	}
}

func TestAuthAuditNTLMNegotiate(t *testing.T) {
	srv := httptest.NewServer(challenge("Negotiate", "NTLM"))
	res := runAuth(t, srv.URL)
	srv.Close()
	authFinding(t, res, "Windows/NTLM-аутентификация (NTLM/Negotiate) поверх незашифрованного HTTP", model.SeverityMedium)
	if len(res.Findings) != 1 {
		t.Errorf("ожидали одну находку: %s", titles(res.Findings))
	}
	if !strings.Contains(res.Limitation, "Активный обмен NTLM Type 1 для извлечения метаданных домена не выполнялся в рамках строго пассивного режима") {
		t.Errorf("Limitation: %q", res.Limitation)
	}
	tls := httptest.NewTLSServer(challenge("NTLM"))
	res = runAuth(t, tls.URL)
	tls.Close()
	authFinding(t, res, "Обнаружена аутентификация NTLM/Negotiate", model.SeverityInfo)
	if !strings.Contains(res.Limitation, "NTLM Type 1") {
		t.Errorf("Limitation: %q", res.Limitation)
	}
}

func TestAuthSchemesIgnoreRealmText(t *testing.T) {
	got := authSchemes([]string{"Bearer realm=\"basic ntlm negotiate\"", "Digest realm=\"x\", qop=\"auth\""})
	if len(got) != 0 {
		t.Errorf("слова в realm приняты за схемы: %v", got)
	}
	got = authSchemes([]string{"Bearer, Basic realm=\"a\"", "negotiate"})
	if !got["basic"] || !got["negotiate"] || got["ntlm"] {
		t.Errorf("%v", got)
	}
}

func htmlPage(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(body))
	})
}

func TestAuthAuditPasswordForms(t *testing.T) {
	// HTTP-страница, относительный action -> high
	srv := httptest.NewServer(htmlPage("<html><FORM method=post action='/login'><input name=u><INPUT TYPE=PASSWORD name=p></FORM></html>"))
	res := runAuth(t, srv.URL)
	srv.Close()
	f := authFinding(t, res, "Форма ввода пароля передаётся по незашифрованному HTTP", model.SeverityHigh)
	if !strings.Contains(f.Evidence, "action=\"/login\"") {
		t.Errorf("Evidence: %s", f.Evidence)
	}
	// HTTP-страница без action -> high
	srv = httptest.NewServer(htmlPage("<form><input type=\"password\" name=\"pwd\"></form>"))
	res = runAuth(t, srv.URL)
	srv.Close()
	authFinding(t, res, "передаётся по незашифрованному HTTP", model.SeverityHigh)

	// HTTPS-страница с action="http://..." -> high
	tls := httptest.NewTLSServer(htmlPage("<form action=\"http://legacy.example.com/auth\" method=\"post\"><input type=\"text\" name=\"u\"><input type=\"password\" name=\"p\" value=\"\"></form>"))
	res = runAuth(t, tls.URL)
	tls.Close()
	f = authFinding(t, res, "на HTTPS-странице отправляет данные на незашифрованный HTTP", model.SeverityHigh)
	if !strings.Contains(f.Evidence, "http://legacy.example.com/auth") {
		t.Errorf("Evidence: %s", f.Evidence)
	}
	// чистая HTTPS-форма -> 0 находок
	tls = httptest.NewTLSServer(htmlPage("<form action=\"/login\"><input type=\"password\" name=\"p\"></form><form action=\"https://sso.example.com/\"><input type=password></form>"))
	res = runAuth(t, tls.URL)
	tls.Close()
	if len(res.Findings) != 0 {
		t.Errorf("ложные находки на чистой HTTPS-форме: %s", titles(res.Findings))
	}
	// форма без пароля и поле пароля вне формы -> 0 находок
	srv = httptest.NewServer(htmlPage("<form action=\"/search\"><input type=\"text\" name=\"q\"></form><input type=\"password\"><formation>x</formation>"))
	res = runAuth(t, srv.URL)
	srv.Close()
	if len(res.Findings) != 0 {
		t.Errorf("ложные находки: %s", titles(res.Findings))
	}
}

func TestAuthAuditFormsOnlyOn2xxHTML(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(500)
		_, _ = w.Write([]byte("<form><input type=password></form>"))
	}))
	defer srv.Close()
	if res := runAuth(t, srv.URL); len(res.Findings) != 0 {
		t.Errorf("форма на ответе 500 не анализируется: %s", titles(res.Findings))
	}
	json := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"html\":\"<form><input type=password></form>\"}"))
	}))
	defer json.Close()
	if res := runAuth(t, json.URL); len(res.Findings) != 0 {
		t.Errorf("не-HTML ответ не анализируется: %s", titles(res.Findings))
	}
}

func TestPasswordFormsParser(t *testing.T) {
	forms := passwordForms("<form id=a action=\"https://x/\"><input type=password></form><form><input type='text'></form><form action=/b><input class=x type=\"Password\"></form>")
	if len(forms) != 2 || forms[0].action != "https://x/" || forms[1].action != "/b" || !forms[1].hasAction {
		t.Errorf("%+v", forms)
	}
	forms = passwordForms("<form><input type=password>")
	if len(forms) != 1 || forms[0].hasAction {
		t.Errorf("незакрытая форма: %+v", forms)
	}
}
