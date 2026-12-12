package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type cliPKI struct {
	caPEM   []byte
	srvCert tls.Certificate
}

func mkPKI(t *testing.T) cliPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CLI Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	lDER, err := x509.CreateCertificate(rand.Reader, lt, caCert, &lk.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return cliPKI{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		srvCert: tls.Certificate{Certificate: [][]byte{lDER}, PrivateKey: lk}}
}

func startCLITLS(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "https://" + ln.Addr().String() + "/"
}

type targetJSON struct {
	Findings []struct {
		Title  string `json:"title"`
		Module string `json:"module"`
	} `json:"findings"`
	Target struct {
		AllowedPorts []int `json:"allowed_ports"`
	} `json:"target"`
}

func readReports(t *testing.T, dir string) []targetJSON {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	var out []targetJSON
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") || strings.HasPrefix(e.Name(), "summary") {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		var tj targetJSON
		if err := json.Unmarshal(b, &tj); err != nil {
			t.Fatal(err)
		}
		out = append(out, tj)
	}
	return out
}

func untrustedCount(reps []targetJSON) int {
	n := 0
	for _, r := range reps {
		for _, f := range r.Findings {
			if strings.Contains(f.Title, "не доверенный") {
				n++
			}
		}
	}
	return n
}

func TestCLICAFileRemovesFalseUntrustedFinding(t *testing.T) {
	pki := mkPKI(t)
	url := startCLITLS(t, pki.srvCert)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(caPath, pki.caPEM, 0o600)

	out1 := filepath.Join(t.TempDir(), "o1")
	if code := run([]string{"-url", url, "-out", out1, "-timeout", "3s"}); code != 0 {
		t.Fatalf("без -ca-file код %d", code)
	}
	if untrustedCount(readReports(t, out1)) == 0 {
		t.Skip("тестовый CA оказался в системном хранилище — сравнение невозможно")
	}
	out2 := filepath.Join(t.TempDir(), "o2")
	if code := run([]string{"-url", url, "-out", out2, "-timeout", "3s", "-ca-file", caPath}); code != 0 {
		t.Fatalf("с -ca-file код %d", code)
	}
	if n := untrustedCount(readReports(t, out2)); n != 0 {
		t.Errorf("с -ca-file ложных находок о доверии: %d", n)
	}
}

func TestCLICAFileInvalidIsUsageError(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pem")
	_ = os.WriteFile(bad, []byte("not a certificate"), 0o600)
	for _, p := range []string{bad, filepath.Join(dir, "missing.pem")} {
		out := filepath.Join(dir, "out-"+filepath.Base(p))
		if code := run([]string{"-url", "http://127.0.0.1:1/", "-out", out, "-ca-file", p}); code != 2 {
			t.Errorf("%s: код %d, ожидался 2", p, code)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: скан не должен был стартовать (создан каталог отчётов)", p)
		}
	}
}

func TestCLITargetsCSVPerTargetPorts(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "t.csv")
	_ = os.WriteFile(csvPath, []byte("url,ports\nhttp://127.0.0.1:1/,\"2,3\"\nhttp://127.0.0.2:1/,\n"), 0o644)
	out := filepath.Join(dir, "out")
	_ = run([]string{"-targets", csvPath, "-out", out, "-timeout", "1s"})
	reps := readReports(t, out)
	if len(reps) != 2 {
		t.Fatalf("отчётов %d", len(reps))
	}
	got := map[string]bool{}
	for _, r := range reps {
		b, _ := json.Marshal(r.Target.AllowedPorts)
		got[string(b)] = true
	}
	if !got["[1,2,3]"] || !got["[1]"] {
		t.Errorf("AllowedPorts по целям: %v", got)
	}
}
