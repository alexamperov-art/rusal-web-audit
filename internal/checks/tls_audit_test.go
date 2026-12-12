package checks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/ratelimit"
	"rusal-web-audit/internal/scope"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-240 * time.Hour), NotAfter: time.Now().Add(240 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{cert: c, key: key, pool: pool}
}

type certOpts struct {
	dns      []string
	ips      []net.IP
	nb, na   time.Time
	ca       *testCA // nil — самоподписанный
	rsaStore bool
}

func issueCert(t *testing.T, o certOpts) tls.Certificate {
	t.Helper()
	if o.nb.IsZero() {
		o.nb = time.Now().Add(-1 * time.Hour)
	}
	if o.na.IsZero() {
		o.na = time.Now().Add(90 * 24 * time.Hour)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "svc.test", Organization: []string{"Test"}},
		NotBefore: o.nb, NotAfter: o.na, DNSNames: o.dns, IPAddresses: o.ips,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	parent, signer := tmpl, any(key)
	if o.ca != nil {
		parent, signer = o.ca.cert, o.ca.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

var loopback = []net.IP{net.ParseIP("127.0.0.1")}

func startTLSServer(t *testing.T, cfg *tls.Config) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func withRoots(t *testing.T, ca *testCA) {
	t.Helper()
	old := tlsAuditRoots
	if ca != nil {
		tlsAuditRoots = ca.pool
	} else {
		tlsAuditRoots = x509.NewCertPool()
	}
	t.Cleanup(func() { tlsAuditRoots = old })
}

func findTitle(res model.CheckResult, sub string) *model.Finding {
	for i := range res.Findings {
		if strings.Contains(res.Findings[i].Title, sub) {
			return &res.Findings[i]
		}
	}
	return nil
}

func runTLS(t *testing.T, target model.Target) model.CheckResult {
	t.Helper()
	return TLSAudit{}.Run(context.Background(), target, Config{Timeout: 3 * time.Second})
}

func expectFinding(t *testing.T, res model.CheckResult, sub string, sev model.Severity, port int) {
	t.Helper()
	f := findTitle(res, sub)
	if f == nil {
		t.Fatalf("нет находки %q; есть: %s", sub, titles(res.Findings))
	}
	if f.Status != model.StatusConfirmed || f.Severity != sev || f.CVSSv31 != nil || f.Port != port || f.Module != "tls_audit" || f.Evidence == "" || f.Recommendation == "" || f.SeverityRationale == "" {
		t.Errorf("находка %q заполнена неверно: %+v", sub, *f)
	}
}

func TestTLSAuditExpiredCertificate(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	cert := issueCert(t, certOpts{ips: loopback, nb: time.Now().Add(-48 * time.Hour), na: time.Now().Add(-24 * time.Hour), ca: ca})
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	res := runTLS(t, mustTarget(t, srv.URL))
	p := portOf2(t, srv)
	expectFinding(t, res, "просрочен", model.SeverityHigh, p)
	if f := findTitle(res, "просрочен"); !strings.Contains(f.Evidence, "NotAfter:") || !strings.Contains(f.Evidence, "Subject:") || !strings.Contains(f.Evidence, "Issuer:") {
		t.Errorf("в Evidence нет полей сертификата: %s", f.Evidence)
	}
	if findTitle(res, "не доверенный") != nil || findTitle(res, "Имя хоста") != nil {
		t.Errorf("срок не должен порождать находки о доверии/имени: %s", titles(res.Findings))
	}
	if len(res.Services) != 1 || res.Services[0].Port != p || res.Services[0].Service != "https" || res.Services[0].Version != "unknown" || !strings.HasPrefix(res.Services[0].Basis, "TLS handshake: TLS ") {
		t.Errorf("служба: %+v", res.Services)
	}
}

func TestTLSAuditNotYetValidAndExpiringSoon(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	future := issueCert(t, certOpts{ips: loopback, nb: time.Now().Add(24 * time.Hour), na: time.Now().Add(100 * 24 * time.Hour), ca: ca})
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{future}})
	res := runTLS(t, mustTarget(t, srv.URL))
	expectFinding(t, res, "ещё не действителен", model.SeverityHigh, portOf2(t, srv))

	soon := issueCert(t, certOpts{ips: loopback, na: time.Now().Add(10 * 24 * time.Hour), ca: ca})
	srv2 := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{soon}})
	res = runTLS(t, mustTarget(t, srv2.URL))
	expectFinding(t, res, "истекает менее чем через 30 дней", model.SeverityLow, portOf2(t, srv2))
	if findTitle(res, "просрочен") != nil {
		t.Error("ложная находка «просрочен»")
	}
}

func TestTLSAuditSelfSignedValid(t *testing.T) {
	withRoots(t, nil)
	cert := issueCert(t, certOpts{ips: loopback})
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	res := runTLS(t, mustTarget(t, srv.URL))
	expectFinding(t, res, "не доверенный", model.SeverityMedium, portOf2(t, srv))
	f := findTitle(res, "не доверенный")
	if !strings.Contains(f.Description, "самоподписан") || !strings.Contains(f.Recommendation, "корпоративн") {
		t.Errorf("нет пояснения про самоподписанный/корпоративный УЦ: %+v", *f)
	}
	for _, bad := range []string{"Имя хоста", "просрочен", "ещё не действителен", "истекает", "Слабый", "Короткий", "устаревший"} {
		if findTitle(res, bad) != nil {
			t.Errorf("ложная находка %q: %s", bad, titles(res.Findings))
		}
	}
}

func TestTLSAuditHostnameMismatch(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	cert := issueCert(t, certOpts{dns: []string{"other.example.com"}, ca: ca})
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	res := runTLS(t, mustTarget(t, srv.URL))
	expectFinding(t, res, "Имя хоста не соответствует", model.SeverityHigh, portOf2(t, srv))
	if f := findTitle(res, "Имя хоста"); !strings.Contains(f.Evidence, "other.example.com") {
		t.Errorf("в Evidence нет DNSNames: %s", f.Evidence)
	}
	if findTitle(res, "не доверенный") != nil {
		t.Error("цепочка доверенная — ложная находка о недоверии")
	}
}

func TestTLSAuditLegacyProtocols(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	cert := issueCert(t, certOpts{ips: loopback, ca: ca})
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10})
	res := runTLS(t, mustTarget(t, srv.URL))
	p := portOf2(t, srv)
	expectFinding(t, res, "TLS 1.0", model.SeverityHigh, p)
	expectFinding(t, res, "TLS 1.1", model.SeverityHigh, p)
	if f := findTitle(res, "TLS 1.0"); !strings.Contains(f.Evidence, "TLS_") || !strings.Contains(f.Recommendation, "TLSv1.2") {
		t.Errorf("шифр или рекомендация отсутствуют: %+v", *f)
	}
}

func TestTLSAuditModernTLS13NoFalseFindings(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	cert := issueCert(t, certOpts{ips: loopback, ca: ca})
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	res := runTLS(t, mustTarget(t, srv.URL))
	if len(res.Findings) != 0 || res.Status != model.CheckOK {
		t.Errorf("ложные находки/статус: %s %s %q", titles(res.Findings), res.Status, res.Limitation)
	}
	if len(res.Services) != 1 || !strings.Contains(res.Services[0].Basis, "TLS 1.3") {
		t.Errorf("служба: %+v", res.Services)
	}
}

func TestTLSAuditCBCCipherLow(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	cert := issueCert(t, certOpts{ips: loopback, ca: ca})
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}})
	res := runTLS(t, mustTarget(t, srv.URL))
	expectFinding(t, res, "без AEAD", model.SeverityLow, portOf2(t, srv))
	if f := findTitle(res, "без AEAD"); !strings.Contains(f.Evidence, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA") {
		t.Errorf("имя шифра не в Evidence: %s", f.Evidence)
	}
	if findTitle(res, "устаревший") != nil {
		t.Error("ложная находка о TLS 1.0/1.1")
	}
}

func TestTLSAuditHTTPTargetWithoutHTTPSPortInScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	tg := mustTarget(t, srv.URL)
	res := runTLS(t, tg)
	expectFinding(t, res, "незашифрованному протоколу HTTP", model.SeverityMedium, tg.TargetPort)
	f := findTitle(res, "незашифрованному")
	if f.Component != "HTTP/HTTPS" {
		t.Errorf("Component=%q", f.Component)
	}
	if !strings.Contains(res.Limitation, "Порт 443 не входит в AllowedPorts: проверка доступности HTTPS и редиректа HTTP→HTTPS пропущена") {
		t.Errorf("Limitation: %q", res.Limitation)
	}
	if len(res.Findings) != 1 || len(res.Services) != 0 {
		t.Errorf("лишние находки/службы: %s %+v", titles(res.Findings), res.Services)
	}
}

func TestTLSAuditHTTPRedirectToHTTPS(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	cert := issueCert(t, certOpts{ips: loopback, ca: ca})
	tlsSrv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	httpsPort := portOf2(t, tlsSrv)
	old := httpsStdPort
	httpsStdPort = httpsPort
	defer func() { httpsStdPort = old }()

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://127.0.0.1:"+strconv.Itoa(httpsPort)+"/", http.StatusMovedPermanently)
	}))
	defer redir.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer plain.Close()

	pf := model.PortFilter{Mode: model.PortModeCustom, Ports: []int{httpsPort}}
	tg1, _ := scope.ParseTarget(redir.URL, pf)
	res := runTLS(t, tg1)
	if findTitle(res, "не перенаправляет") != nil {
		t.Errorf("редирект есть, а находка о его отсутствии выдана: %s", titles(res.Findings))
	}
	if findTitle(res, "незашифрованному") == nil || len(res.Services) != 1 || res.Services[0].Port != httpsPort {
		t.Errorf("ожидали HTTP-находку и проверку HTTPS: %s %+v", titles(res.Findings), res.Services)
	}

	tg2, _ := scope.ParseTarget(plain.URL, pf)
	res = runTLS(t, tg2)
	expectFinding(t, res, "не перенаправляет", model.SeverityLow, tg2.TargetPort)

	// редирект на https-порт, не входящий в AllowedPorts, не оценивается
	tg3, _ := scope.ParseTarget(redir.URL, model.PortFilter{Mode: model.PortModeCustom, Ports: []int{httpsPort}})
	tg3.AllowedPorts = []int{tg3.TargetPort}
	httpsStdPort = httpsPort + 1
	res = runTLS(t, tg3)
	if !strings.Contains(res.Limitation, "не входит в AllowedPorts") || len(res.Services) != 0 {
		t.Errorf("scope нарушен: %q %+v", res.Limitation, res.Services)
	}
}

func TestTLSAuditHTTPSUnreachableIsError(t *testing.T) {
	p := closedPort(t)
	res := runTLS(t, customTarget(t, "https://127.0.0.1:"+strconv.Itoa(p)+"/", ""))
	if res.Status != model.CheckError || len(res.Findings) != 0 {
		t.Errorf("status=%s err=%q findings=%d", res.Status, res.Error, len(res.Findings))
	}
}

func TestTLSAuditNonTLSPortIsPartialWithoutFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	tg := mustTarget(t, strings.Replace(srv.URL, "http://", "https://", 1))
	res := runTLS(t, tg)
	if res.Status != model.CheckPartial || len(res.Findings) != 0 || !strings.Contains(res.Limitation, "TLS handshake") {
		t.Errorf("status=%s lim=%q findings=%s", res.Status, res.Limitation, titles(res.Findings))
	}
}

func TestTLSAuditRespectsRateLimiter(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	cert := issueCert(t, certOpts{ips: loopback, ca: ca})
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	start := time.Now()
	// 3 соединения (основное + TLS 1.0 + TLS 1.1) при 10 rps => не быстрее ~200 мс
	_ = TLSAudit{}.Run(context.Background(), mustTarget(t, srv.URL), Config{Timeout: 3 * time.Second, Limiter: ratelimit.NewForTest(10)})
	if d := time.Since(start); d < 180*time.Millisecond {
		t.Errorf("handshake-пробы не ждут лимитер: %v", d)
	}
}

func TestWeakSignatureAndShortRSA(t *testing.T) {
	short, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	long, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if bits, ok := shortRSAKey(&x509.Certificate{PublicKey: &short.PublicKey}); !ok || bits != 1024 {
		t.Errorf("1024 бита не распознаны: %d %v", bits, ok)
	}
	if _, ok := shortRSAKey(&x509.Certificate{PublicKey: &long.PublicKey}); ok {
		t.Error("RSA 2048 принят за короткий")
	}
	if _, ok := shortRSAKey(&x509.Certificate{PublicKey: &ecdsa.PublicKey{}}); ok {
		t.Error("ECDSA принят за короткий RSA")
	}
	for _, a := range []x509.SignatureAlgorithm{x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1} {
		if _, weak := weakSignature(&x509.Certificate{SignatureAlgorithm: a}); !weak {
			t.Errorf("%v не распознан как слабый", a)
		}
	}
	for _, a := range []x509.SignatureAlgorithm{x509.SHA256WithRSA, x509.ECDSAWithSHA256, x509.PureEd25519} {
		if _, weak := weakSignature(&x509.Certificate{SignatureAlgorithm: a}); weak {
			t.Errorf("%v принят за слабый", a)
		}
	}
}

func TestTLSAuditShortRSAKeyFinding(t *testing.T) {
	ca := newTestCA(t)
	withRoots(t, ca)
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "rsa.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour), IPAddresses: loopback,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12})
	res := runTLS(t, mustTarget(t, srv.URL))
	expectFinding(t, res, "Короткий RSA-ключ", model.SeverityMedium, portOf2(t, srv))
	if f := findTitle(res, "Короткий RSA"); !strings.Contains(f.Evidence, "1024") {
		t.Errorf("Evidence: %s", f.Evidence)
	}
}

func portOf2(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	_, ps, _ := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(srv.URL, "https://"), "http://"))
	p, _ := strconv.Atoi(ps)
	return p
}

// Просроченный лист (2020–2021), подписанный сейчас действующим промежуточным УЦ (2026–2028 по меркам теста: «сейчас» ± 10 дней).
// Находка о просроченном листе есть, находки о просроченном промежуточном или корневом сертификате нет.
func TestTLSAuditExpiredLeafUnderValidIntermediateNoFalseChainFinding(t *testing.T) {
	root := newTestCA(t)
	withRoots(t, root)
	ikey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	itmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore: time.Now().Add(-120 * time.Hour), NotAfter: time.Now().Add(120 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	ider, err := x509.CreateCertificate(rand.Reader, itmpl, root.cert, &ikey.PublicKey, root.key)
	if err != nil {
		t.Fatal(err)
	}
	icert, err := x509.ParseCertificate(ider)
	if err != nil {
		t.Fatal(err)
	}
	inter := &testCA{cert: icert, key: ikey}
	nb := time.Date(2020, 7, 1, 0, 0, 0, 0, time.UTC)
	na := time.Date(2021, 7, 1, 0, 0, 0, 0, time.UTC)
	leaf := issueCert(t, certOpts{ips: loopback, nb: nb, na: na, ca: inter})
	leaf.Certificate = append(leaf.Certificate, ider)
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{leaf}})
	res := runTLS(t, mustTarget(t, srv.URL))
	expectFinding(t, res, "Сертификат TLS просрочен", model.SeverityHigh, portOf2(t, srv))
	if f := findTitle(res, "Промежуточный сертификат"); f != nil {
		t.Errorf("ложная находка о промежуточном сертификате: %s", f.Evidence)
	}
	if f := findTitle(res, "не доверенный"); f != nil {
		t.Errorf("ложная находка о доверии: %s", f.Evidence)
	}
}
