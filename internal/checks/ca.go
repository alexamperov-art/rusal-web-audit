package checks

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

// LoadCAPool загружает дополнительный доверенный CA из PEM-файла (-ca-file):
// берутся системные корни (x509.SystemCertPool; при ошибке — пустой пул) и к ним добавляются
// все сертификаты CERTIFICATE из файла. Ошибка — если файл не читается или не содержит
// ни одного корректного PEM-сертификата.
func LoadCAPool(path string) (*x509.CertPool, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, fmt.Errorf("не удалось прочитать файл CA %q: %w", path, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	n := 0
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, perr := x509.ParseCertificate(blk.Bytes)
		if perr != nil {
			return nil, 0, fmt.Errorf("файл CA %q содержит некорректный сертификат: %v", path, perr)
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 {
		msg := "не содержит ни одного PEM-сертификата (ожидаются блоки -----BEGIN CERTIFICATE-----)"
		if strings.TrimSpace(string(data)) == "" {
			msg = "пуст"
		}
		return nil, 0, fmt.Errorf("файл CA %q %s", path, msg)
	}
	return pool, n, nil
}
