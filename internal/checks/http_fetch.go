package checks

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"rusal-web-audit/internal/model"
	"rusal-web-audit/internal/scope"
)

// scopedFetcher — общий безопасный GET для модулей auth_audit и exposure_audit:
// каждый запрос и каждый редирект ждёт лимитер, редиректы только через scope.AllowRedirect
// (или не выполняются вовсе), при ошибке сертификата — повтор без проверки (certFallback).
type scopedFetcher struct {
	target model.Target
	cfg    Config
	follow bool // следовать редиректам внутри scope

	insecure        bool
	bo              *backoffTracker
	certFallback    bool
	blockedRedirect string
	redirectLimit   bool
}

func (f *scopedFetcher) client() *http.Client {
	tr := &http.Transport{
		Proxy: nil, DisableKeepAlives: true,
		TLSHandshakeTimeout: f.cfg.Timeout, ResponseHeaderTimeout: f.cfg.Timeout,
		TLSClientConfig: &tls.Config{RootCAs: f.cfg.RootCAs, InsecureSkipVerify: f.insecure, MinVersion: tls.VersionTLS10}, // #nosec G402 — только чтение после отказа проверки сертификата
	}
	return &http.Client{
		Transport: tr, Timeout: f.cfg.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !f.follow {
				return http.ErrUseLastResponse
			}
			if !scope.AllowRedirect(f.target, req.URL) {
				f.blockedRedirect = req.URL.String()
				return http.ErrUseLastResponse
			}
			if len(via) >= maxRedirects {
				f.redirectLimit = true
				return http.ErrUseLastResponse
			}
			return f.cfg.Wait(req.Context())
		},
	}
}

// get выполняет GET и читает не более maxBody байт тела.
func (f *scopedFetcher) get(ctx context.Context, rawURL string, maxBody int64) (*http.Response, []byte, error) {
	return f.fetch(ctx, http.MethodGet, rawURL, maxBody)
}

// fetch выполняет GET или HEAD (другие методы запрещены: модули строго пассивны) и читает не более maxBody байт тела.
func (f *scopedFetcher) fetch(ctx context.Context, method, rawURL string, maxBody int64) (*http.Response, []byte, error) {
	if method != http.MethodGet && method != http.MethodHead {
		return nil, nil, fmt.Errorf("метод %s запрещён: допустимы только GET и HEAD", method)
	}
	do := func() (*http.Response, error) {
		if err := f.cfg.Wait(ctx); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", uaOf(f.cfg))
		req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		resp, err := f.client().Do(req)
		if f.bo != nil {
			f.bo.note429(f.cfg, resp)
		}
		return resp, err
	}
	resp, err := do()
	if err != nil && !f.insecure && strings.EqualFold(f.target.Scheme, "https") && isCertError(err) {
		f.insecure, f.certFallback = true, true
		resp, err = do()
	}
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp, body, nil
}

// urlPort — эффективный порт URL (с учётом 80/443).
func urlPort(scheme, port string, fallback int) int {
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			return n
		}
	}
	switch strings.ToLower(scheme) {
	case "https":
		return 443
	case "http":
		return 80
	}
	return fallback
}
