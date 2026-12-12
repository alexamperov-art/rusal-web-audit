package checks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/report"
	"rusal-web-audit/internal/scope"
)

// Фикс 1: редирект HTTP→HTTPS вне scope не даёт находки «нет редиректа».
func TestTLSAuditRedirectOutsideScopeNotEvaluated(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	cert := issueCert(t, certOpts{ips: loopback, ca: ca})
	tlsSrv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	httpsPort := portOf2(t, tlsSrv)
	old := httpsStdPort
	httpsStdPort = httpsPort
	defer func() { httpsStdPort = old }()

	for name, loc := range map[string]string{
		"внешний HTTPS-шлюз": "https://sso.external.example/login",
		"HTTP-редирект":      "/other",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, loc, http.StatusFound)
		}))
		tg, _ := scope.ParseTarget(srv.URL, model.PortFilter{Mode: model.PortModeCustom, Ports: []int{httpsPort}})
		res := runTLS(t, tg)
		srv.Close()
		if findTitle(res, "не перенаправляет") != nil {
			t.Errorf("%s: ложная находка «нет редиректа»: %s", name, titles(res.Findings))
		}
		want := "наличие редиректа HTTP→HTTPS не оценено"
		if strings.HasPrefix(loc, "https://") {
			want = "Редирект HTTP→HTTPS ведёт вне scope и не оценён"
		}
		if !strings.Contains(res.Limitation, want) {
			t.Errorf("%s: нет ограничения %q: %q", name, want, res.Limitation)
		}
	}
}

func TestClassifyHTTPSRedirect(t *testing.T) {
	tg, _ := scope.ParseTarget("http://example.com/app", model.PortFilter{Mode: model.PortModeCustom, Ports: []int{443}})
	mk := func(code int, loc string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, "http://example.com/app", nil)
		h := http.Header{}
		if loc != "" {
			h.Set("Location", loc)
		}
		return &http.Response{StatusCode: code, Header: h, Request: req}
	}
	cases := []struct {
		code int
		loc  string
		want redirectState
	}{
		{200, "", noRedirect},
		{301, "https://example.com/app/", redirectToHTTPS},
		{302, "https://login.other.example/", redirectNotEvaluated},
		{302, "https://example.com/elsewhere", redirectNotEvaluated},
		{302, "http://example.com/app/x", redirectNotEvaluated},
		{302, "", redirectNotEvaluated},
		{404, "", redirectNotEvaluated},
		{500, "", redirectNotEvaluated},
	}
	for _, c := range cases {
		if got, _ := classifyHTTPSRedirect(tg, mk(c.code, c.loc)); got != c.want {
			t.Errorf("%d %q: %v, ожидали %v", c.code, c.loc, got, c.want)
		}
	}
}

// Фикс 2: CORS-проба с кодом >= 400 не анализируется.
func TestHTTPSecurityCORSProbeErrorStatusNotEvaluated(t *testing.T) {
	for _, code := range []int{403, 404, 500} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if o := r.Header.Get("Origin"); o != "" {
				w.Header().Set("Access-Control-Allow-Origin", o)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.WriteHeader(code)
				return
			}
			w.WriteHeader(200)
		}))
		res := runHS(t, srv.URL)
		srv.Close()
		for _, f := range res.Findings {
			if f.Component == "CORS" {
				t.Errorf("HTTP %d: CORS-находка при ошибочном ответе: %s", code, f.Title)
			}
		}
		if !strings.Contains(res.Limitation, "CORS-проба вернула статус "+strconv.Itoa(code)+", заголовки не оценивались") {
			t.Errorf("HTTP %d: нет ограничения: %q", code, res.Limitation)
		}
	}
}

func TestHTTPSecurityCORSTextIsObservational(t *testing.T) {
	srv := httptest.NewServer(corsHandler(func(o string, h http.Header) {
		h.Set("Access-Control-Allow-Origin", o)
		h.Set("Access-Control-Allow-Credentials", "true")
	}))
	defer srv.Close()
	res := runHS(t, srv.URL)
	f := hsFinding(t, res, "тестовый сторонний Origin", model.StatusConfirmed, model.SeverityHigh)
	all := f.Title + " " + f.Description + " " + f.SeverityRationale
	if strings.Contains(strings.ToLower(all), "любой") || strings.Contains(strings.ToLower(all), "произвольн") {
		t.Errorf("текст обобщает наблюдение: %s", all)
	}
	if !strings.Contains(f.Description, "https://audit-cors-check.invalid") || !strings.Contains(f.Description, "Фактический риск зависит от наличия чувствительных данных и аутентификации") {
		t.Errorf("нет оговорки о фактическом риске: %s", f.Description)
	}
}

// Фикс 3: ограничения проверки шифров и проб TLS 1.0/1.1.
func TestTLSAuditCipherAndLegacyLimitations(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	cert := issueCert(t, certOpts{ips: loopback, ca: ca})
	modern := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	res := runTLS(t, mustTarget(t, modern.URL))
	for _, want := range []string{
		"Проверка шифров ограничена набором, согласованным при стандартном рукопожатии клиента Go",
		"Отказ проб TLS 1.0/1.1 не гарантирует их отключение на сервере",
	} {
		if !strings.Contains(res.Limitation, want) {
			t.Errorf("нет ограничения %q: %q", want, res.Limitation)
		}
	}
	if len(res.Findings) != 0 {
		t.Errorf("ложные находки: %s", titles(res.Findings))
	}
	legacy := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10})
	res = runTLS(t, mustTarget(t, legacy.URL))
	if strings.Contains(res.Limitation, "Отказ проб TLS 1.0/1.1") {
		t.Errorf("обе пробы прошли, ограничение лишнее: %q", res.Limitation)
	}
	if !strings.Contains(res.Limitation, "Проверка шифров ограничена") {
		t.Errorf("нет ограничения по шифрам: %q", res.Limitation)
	}
}

// Фикс 4: ошибка ExtKeyUsage из leaf.Verify не теряется.
func TestTLSAuditIncompatibleKeyUsageNotSwallowed(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(4242), Subject: pkix.Name{CommonName: "mail.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour), IPAddresses: loopback,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12})
	res := runTLS(t, mustTarget(t, srv.URL))
	expectFinding(t, res, "ExtKeyUsage", model.SeverityMedium, portOf2(t, srv))
	if f := findTitle(res, "ExtKeyUsage"); f.Component != "TLS-сертификат" || !strings.Contains(f.Evidence, "ошибка проверки") {
		t.Errorf("находка: %+v", *f)
	}
}

func TestClassifyVerifyErrorNeverSilent(t *testing.T) {
	res := model.CheckResult{Status: model.CheckOK}
	a := &tlsAuditor{target: model.Target{NormalizedURL: "https://x/", Host: "x"}, res: &res, now: time.Now()}
	leaf := &x509.Certificate{}
	a.classifyVerifyError(443, leaf, "ev", errors.New("x509: something new"))
	a.classifyVerifyError(443, leaf, "ev", x509.CertificateInvalidError{Cert: leaf, Reason: x509.TooManyIntermediates})
	if !strings.Contains(res.Limitation, "something new") || strings.Count(res.Limitation, "проверка цепочки") != 2 || res.Status != model.CheckPartial {
		t.Errorf("ошибки Verify потеряны: %q (%s)", res.Limitation, res.Status)
	}
	inter := &x509.Certificate{Subject: pkix.Name{CommonName: "Intermediate"}, Raw: []byte{1}}
	a.classifyVerifyError(443, &x509.Certificate{Raw: []byte{2}}, "ev", x509.CertificateInvalidError{Cert: inter, Reason: x509.Expired})
	if findTitle(res, "Промежуточный сертификат") == nil {
		t.Errorf("нет находки об истёкшем промежуточном: %s", titles(res.Findings))
	}
}

// Фикс 5: нестандартные атрибуты Set-Cookie заменяются на <redacted-attr>.
func TestHTTPSecurityCookieNonStandardAttrRedacted(t *testing.T) {
	srv := httptest.NewServer(htmlHandler(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "sessionid=topsecret; HttpOnly; SecretMeta=leakme123; Path=/")
	}))
	defer srv.Close()
	res := runHS(t, srv.URL)
	tr := model.TargetReport{Target: mustTarget(t, srv.URL), Findings: res.Findings, SummaryCounts: map[model.Severity]int{}}
	js, _ := json.Marshal(tr)
	md := report.TargetMarkdown(tr)
	seen := false
	for _, f := range res.Findings {
		if strings.HasPrefix(f.Component, "Cookie") {
			seen = true
			if !strings.Contains(f.Evidence, "sessionid=<redacted>; HttpOnly; <redacted-attr>; Path=/") {
				t.Errorf("Evidence: %s", f.Evidence)
			}
		}
	}
	if !seen {
		t.Fatalf("нет cookie-находок: %s", titles(res.Findings))
	}
	for _, leak := range []string{"topsecret", "SecretMeta", "leakme123"} {
		if strings.Contains(string(js), leak) || strings.Contains(md, leak) {
			t.Errorf("%q попало в отчёт", leak)
		}
	}
	c, _ := parseSetCookie("a=b; Partitioned; Max-Age=10; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Domain=x.test; AuthToken=secret999; CustomFlag")
	if strings.Contains(c.redacted, "secret999") || strings.Contains(c.redacted, "AuthToken") || strings.Contains(c.redacted, "CustomFlag") ||
		strings.Count(c.redacted, "<redacted-attr>") != 2 || !strings.Contains(c.redacted, "Partitioned; Max-Age=10; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Domain=x.test") {
		t.Errorf("белый список атрибутов: %q", c.redacted)
	}
}
