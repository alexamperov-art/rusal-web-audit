package cve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Options — настройки сопоставления CVE.
type Options struct {
	Enabled   bool   // стадия cve_lookup включена
	Online    bool   // дополнительно запрашивать NVD/OSV (по умолчанию выключено)
	CachePath string // файл локального кэша онлайн-ответов (пусто — без кэша)

	// Поля ниже нужны тестам и тонкой настройке; нулевые значения означают значения по умолчанию.
	NVDBase        string        // по умолчанию https://services.nvd.nist.gov
	OSVBase        string        // по умолчанию https://api.osv.dev
	HTTPClient     *http.Client  // по умолчанию клиент с таймаутом RequestTimeout без переходов по редиректам
	RequestTimeout time.Duration // таймаут одного онлайн-запроса (по умолчанию 8 с)
	OnlineBudget   time.Duration // общий бюджет онлайн-запросов на одну цель (по умолчанию 45 с)
	NVDInterval    time.Duration // минимальный интервал между запросами к NVD (по умолчанию 6.5 с: лимит 5 запросов/30 с без ключа)
	CacheTTL       time.Duration // срок годности записи кэша (по умолчанию 7 суток)
}

const (
	defNVDBase       = "https://services.nvd.nist.gov"
	defOSVBase       = "https://api.osv.dev"
	onlineUserAgent  = "rusal-web-audit-cve/1.0 (passive component lookup)"
	maxOnlinePerComp = 15
	maxOnlineBody    = 8 << 20
)

func (o Options) withDefaults() Options {
	if o.NVDBase == "" {
		o.NVDBase = defNVDBase
	}
	if o.OSVBase == "" {
		o.OSVBase = defOSVBase
	}
	if o.RequestTimeout <= 0 {
		o.RequestTimeout = 8 * time.Second
	}
	if o.OnlineBudget <= 0 {
		o.OnlineBudget = 45 * time.Second
	}
	if o.NVDInterval == 0 {
		o.NVDInterval = 6500 * time.Millisecond
	}
	if o.NVDInterval < 0 {
		o.NVDInterval = 0
	}
	if o.CacheTTL <= 0 {
		o.CacheTTL = 7 * 24 * time.Hour
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{
			Timeout: o.RequestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse // никаких переходов: наружу уходит только то, что мы сами сформировали
			},
		}
	}
	return o
}

// nvdCPE: product -> «vendor:product» в словаре CPE.
var nvdCPE = map[string]string{
	"nginx": "f5:nginx", "apache_http_server": "apache:http_server", "openssh": "openbsd:openssh", "php": "php:php",
	"tomcat": "apache:tomcat", "mysql": "oracle:mysql", "mariadb": "mariadb:mariadb", "postgresql": "postgresql:postgresql",
	"redis": "redis:redis", "python": "python:python", "iis": "microsoft:internet_information_services",
	"nodejs":      "nodejs:node.js",
	"spring_boot": "vmware:spring_boot", "golang": "golang:go", "prometheus": "prometheus:prometheus",
	"jenkins": "jenkins:jenkins", "grafana": "grafana:grafana", "wordpress": "wordpress:wordpress", "drupal": "drupal:drupal",
	"mediawiki": "mediawiki:mediawiki", "typo3": "typo3:typo3", "ghost": "ghost:ghost", "squid": "squid-cache:squid",
	"varnish": "varnish-software:varnish_cache", "jetty": "eclipse:jetty", "ckeditor": "ckeditor:ckeditor",
	"swagger_ui": "smartbear:swagger-ui",
}

// osvPkg: product -> (экосистема, имя пакета) в OSV.dev.
var osvPkg = map[string][2]string{
	"django": {"PyPI", "django"}, "flask": {"PyPI", "flask"}, "werkzeug": {"PyPI", "werkzeug"},
	"gunicorn": {"PyPI", "gunicorn"}, "uvicorn": {"PyPI", "uvicorn"}, "express": {"npm", "express"},
	"jquery": {"npm", "jquery"}, "bootstrap": {"npm", "bootstrap"}, "lodash": {"npm", "lodash"}, "angularjs": {"npm", "angular"},
	"moment": {"npm", "moment"}, "vue": {"npm", "vue"}, "react": {"npm", "react"},
}

// cpeFor строит CPE 2.3 ТОЛЬКО из (product, version). OpenSSH 9.2p1 -> версия 9.2, update p1 (так принято в словаре CPE).
func cpeFor(product string, v Version) (string, bool) {
	vp, ok := nvdCPE[product]
	if !ok {
		return "", false
	}
	nums := make([]string, len(v.Nums))
	for i, n := range v.Nums {
		nums[i] = fmt.Sprint(n)
	}
	upd := "*"
	if v.P > 0 {
		upd = fmt.Sprintf("p%d", v.P)
	}
	return fmt.Sprintf("cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*", vp, strings.Join(nums, "."), upd), true
}

// ---- кэш ----

type cacheItem struct {
	Fetched   time.Time `json:"fetched"`
	Entries   []Entry   `json:"entries"`
	Truncated bool      `json:"truncated,omitempty"` // устаревшее поле (кэш до шага 6.2)
	Notes     []string  `json:"notes,omitempty"`     // пометки о неполноте выдачи (пагинация NVD, лимит)
}

type diskCache struct {
	mu    sync.Mutex
	path  string
	items map[string]cacheItem
}

var (
	cachesMu sync.Mutex
	caches   = map[string]*diskCache{}
)

func openCache(path string) *diskCache {
	if path == "" {
		return nil
	}
	cachesMu.Lock()
	defer cachesMu.Unlock()
	if c, ok := caches[path]; ok {
		return c
	}
	c := &diskCache{path: path, items: map[string]cacheItem{}}
	if b, err := os.ReadFile(path); err == nil {
		var f struct {
			Items map[string]cacheItem `json:"items"`
		}
		if json.Unmarshal(b, &f) == nil && f.Items != nil {
			c.items = f.Items
		}
	}
	caches[path] = c
	return c
}

func (c *diskCache) get(key string, ttl time.Duration) (cacheItem, bool) {
	if c == nil {
		return cacheItem{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	it, ok := c.items[key]
	if !ok || time.Since(it.Fetched) > ttl {
		return cacheItem{}, false
	}
	return it, true
}

func (c *diskCache) put(key string, it cacheItem) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items[key] = it
	b, err := json.MarshalIndent(struct {
		Items map[string]cacheItem `json:"items"`
	}{c.items}, "", " ")
	if err != nil {
		return
	}
	if dir := filepath.Dir(c.path); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	tmp := c.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, c.path)
	}
}

// ---- пейсер NVD ----

var (
	nvdMu   sync.Mutex
	nvdNext time.Time
)

func nvdWait(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		return ctx.Err()
	}
	nvdMu.Lock()
	now := time.Now()
	at := nvdNext
	if at.Before(now) {
		at = now
	}
	nvdNext = at.Add(interval)
	nvdMu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return ctx.Err()
}

// ---- клиент ----

type onlineClient struct {
	o     Options
	cache *diskCache
}

var cveIDRe = regexp.MustCompile("^CVE-\\d{4}-\\d{4,}$")

func (c *onlineClient) doJSON(req *http.Request, out any) error {
	req.Header.Set("User-Agent", onlineUserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.o.HTTPClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("сетевая ошибка: %v", ue.Err)
		}
		return fmt.Errorf("сетевая ошибка: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOnlineBody))
	if err != nil {
		return fmt.Errorf("чтение ответа: %v", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("разбор JSON: %v", err)
	}
	return nil
}

var errNotFound = errors.New("not found")

// lookup возвращает онлайн-записи для (product, version) и пометки о неполноте ответа.
// ТОЛЬКО эти два значения попадают в запросы. Неполные и пре-релизные версии сюда не передаются (см. Analyze);
// дополнительно функция сама отказывается от пре-релизов, чтобы не превратить 1.2.3-rc1 в 1.2.3.
func (c *onlineClient) lookup(ctx context.Context, product string, v Version) ([]Entry, []string, error) {
	if v.Pre {
		return nil, nil, errPrerelease
	}
	var all []Entry
	var notes []string
	if p, ok := osvPkg[product]; ok {
		es, ns, err := c.cached(ctx, "osv", product, v, func() ([]Entry, []string, error) { return c.osv(ctx, product, p[0], p[1], v) })
		if err != nil {
			return nil, nil, err
		}
		all = append(all, es...)
		notes = append(notes, ns...)
	}
	if _, ok := nvdCPE[product]; ok {
		es, ns, err := c.cached(ctx, "nvd", product, v, func() ([]Entry, []string, error) { return c.nvd(ctx, product, v) })
		if err != nil {
			return nil, nil, err
		}
		all = append(all, es...)
		notes = append(notes, ns...)
	}
	return all, notes, nil
}

var errPrerelease = errors.New("пре-релизная версия: точная нормализация для NVD/OSV невозможна")

func (c *onlineClient) cached(ctx context.Context, src, product string, v Version, fetch func() ([]Entry, []string, error)) ([]Entry, []string, error) {
	key := "v2|" + src + "|" + product + "|" + v.String() // v2: в кэше сохраняются и CVE без оценки CVSS v3.1
	if it, ok := c.cache.get(key, c.o.CacheTTL); ok {
		return it.Entries, it.Notes, nil
	}
	es, ns, err := fetch()
	if err != nil {
		return nil, nil, err
	}
	c.cache.put(key, cacheItem{Fetched: time.Now().UTC(), Entries: es, Notes: ns})
	return es, ns, nil
}

type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	Vulnerabilities []struct {
		Cve struct {
			ID           string `json:"id"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				V31 []struct {
					Type     string `json:"type"`
					CvssData struct {
						BaseScore    float64 `json:"baseScore"`
						VectorString string  `json:"vectorString"`
					} `json:"cvssData"`
				} `json:"cvssMetricV31"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

func (c *onlineClient) nvd(ctx context.Context, product string, v Version) ([]Entry, []string, error) {
	cpe, ok := cpeFor(product, v)
	if !ok {
		return nil, nil, nil
	}
	if err := nvdWait(ctx, c.o.NVDInterval); err != nil {
		return nil, nil, fmt.Errorf("NVD: %v", err)
	}
	q := url.Values{}
	q.Set("cpeName", cpe)
	q.Set("resultsPerPage", "200")
	q.Set("noRejected", "")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.o.NVDBase, "/")+"/rest/json/cves/2.0?"+q.Encode(), nil)
	if err != nil {
		return nil, nil, err
	}
	var resp nvdResponse
	if err := c.doJSON(req, &resp); err != nil {
		if errors.Is(err, errNotFound) {
			return nil, nil, nil // CPE нет в словаре NVD — данных нет, это не ошибка
		}
		return nil, nil, fmt.Errorf("NVD: %v", err)
	}
	label := DisplayName(product) + " " + v.String()
	var notes []string
	if got := resp.StartIndex + len(resp.Vulnerabilities); resp.TotalResults > got {
		notes = append(notes, fmt.Sprintf("NVD: ответ для %s неполный — обработана только первая страница (%d из %d записей); остальные страницы не загружались, поэтому выдача не охватывает всю базу NVD", label, got, resp.TotalResults))
	}
	var out []Entry
	for _, vu := range resp.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(vu.Cve.ID))
		if !cveIDRe.MatchString(id) {
			continue
		}
		desc := ""
		for _, d := range vu.Cve.Descriptions {
			if d.Lang == "en" {
				desc = clip(d.Value, 240)
				break
			}
		}
		// Реальная CVE не отбрасывается из-за отсутствия/нулевой/неконсистентной оценки: она сохраняется без выдуманного CVSS.
		unscored := func(note string) {
			out = append(out, Entry{CVE: id, Product: product, Summary: desc, Source: SourceNVD, Unscored: true, ScoreNote: note})
		}
		if len(vu.Cve.Metrics.V31) == 0 {
			unscored("в NVD для этой CVE нет оценки CVSS v3.1 (метрика отсутствует или ещё не рассчитана)")
			continue
		}
		m := vu.Cve.Metrics.V31[0]
		for _, x := range vu.Cve.Metrics.V31 {
			if x.Type == "Primary" {
				m = x
				break
			}
		}
		calc, err := BaseScore(m.CvssData.VectorString)
		if err != nil || absf(calc-m.CvssData.BaseScore) > 0.05 {
			unscored("оценка CVSS v3.1 в NVD не согласуется с её вектором (или вектор некорректен) — не используется")
			continue
		}
		if m.CvssData.BaseScore <= 0 {
			out = append(out, Entry{CVE: id, Product: product, CVSS: 0, Vector: m.CvssData.VectorString, Summary: desc, Source: SourceNVD,
				ScoreNote: "в NVD оценка CVSS v3.1 опубликована как 0.0 (None)"})
			continue
		}
		by := ""
		if m.Type != "Primary" {
			by = "CNA/ADP"
		}
		out = append(out, Entry{CVE: id, Product: product, CVSS: m.CvssData.BaseScore, Vector: m.CvssData.VectorString,
			Summary: desc, By: by, Source: SourceNVD})
	}
	es, more := topEntries(out, "NVD", label)
	return es, append(notes, more...), nil
}

func absf(x float64) float64 {
	if x < 0 {
		return -x
	}
	return x
}

// topEntries ограничивает выдачу maxOnlinePerComp записями с наибольшим CVSS СРЕДИ ПОЛУЧЕННЫХ (не всей базы).
func topEntries(in []Entry, src, label string) ([]Entry, []string) {
	sort.SliceStable(in, func(i, j int) bool {
		if in[i].CVSS != in[j].CVSS {
			return in[i].CVSS > in[j].CVSS
		}
		return in[i].CVE < in[j].CVE
	})
	if len(in) > maxOnlinePerComp {
		return in[:maxOnlinePerComp], []string{fmt.Sprintf("%s: из полученных записей для %s показаны %d с наибольшим CVSS (получено с CVSS v3.1: %d)", src, label, maxOnlinePerComp, len(in))}
	}
	return in, nil
}

type osvResponse struct {
	Vulns []struct {
		ID       string   `json:"id"`
		Aliases  []string `json:"aliases"`
		Summary  string   `json:"summary"`
		Severity []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
		Affected []struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
			Ranges []struct {
				Events []map[string]string `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
	} `json:"vulns"`
}

// osvVersion возвращает версию для OSV только если её можно передать ТОЧНО: пре-релиз и прочие суффиксы
// (1.2.3-rc1, 1.2.3+build) не превращаются в стабильную 1.2.3.
func osvVersion(v Version) (string, bool) {
	if v.Pre {
		return "", false
	}
	ver := make([]string, len(v.Nums))
	for i, n := range v.Nums {
		ver[i] = fmt.Sprint(n)
	}
	s := strings.Join(ver, ".")
	raw := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(v.Raw), "v"), "V")
	if raw != "" && raw != s {
		return "", false
	}
	return s, true
}

func (c *onlineClient) osv(ctx context.Context, product, eco, name string, v Version) ([]Entry, []string, error) {
	ver, ok := osvVersion(v)
	if !ok {
		return nil, []string{fmt.Sprintf("OSV: запрос для %s %s не выполнялся — версия содержит пре-релизный/сборочный суффикс, точная нормализация невозможна (приведение к стабильной версии исказило бы результат)", DisplayName(product), v.Raw)}, nil
	}
	body, _ := json.Marshal(map[string]any{
		"version": ver,
		"package": map[string]string{"name": name, "ecosystem": eco},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.o.OSVBase, "/")+"/v1/query", bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	var resp osvResponse
	if err := c.doJSON(req, &resp); err != nil {
		if errors.Is(err, errNotFound) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("OSV: %v", err)
	}
	var out []Entry
	for _, vu := range resp.Vulns {
		id := ""
		for _, a := range append([]string{vu.ID}, vu.Aliases...) {
			if a = strings.ToUpper(strings.TrimSpace(a)); cveIDRe.MatchString(a) {
				id = a
				break
			}
		}
		if id == "" {
			continue
		}
		vec, score, zeroVec := "", 0.0, ""
		for _, s := range vu.Severity {
			if strings.HasPrefix(s.Score, "CVSS:3.1/") {
				if sc, err := BaseScore(s.Score); err == nil {
					if sc > 0 {
						vec, score = s.Score, sc
						break
					}
					zeroVec = s.Score
				}
			}
		}
		if vec == "" {
			// реальная CVE не отбрасывается: без оценки (или с 0.0) сохраняется без выдуманного CVSS
			ent := Entry{CVE: id, Product: product, Summary: clip(vu.Summary, 240), Source: SourceOSV}
			if zeroVec != "" {
				ent.Vector, ent.ScoreNote = zeroVec, "в OSV оценка CVSS v3.1 опубликована как 0.0 (None)"
			} else {
				ent.Unscored, ent.ScoreNote = true, "в OSV для этой записи нет оценки CVSS v3.1"
			}
			out = append(out, ent)
			continue
		}
		var fixed []string
		for _, a := range vu.Affected {
			if !strings.EqualFold(a.Package.Name, name) {
				continue
			}
			for _, r := range a.Ranges {
				for _, e := range r.Events {
					if f := e["fixed"]; f != "" {
						fixed = append(fixed, f)
					}
				}
			}
		}
		out = append(out, Entry{CVE: id, Product: product, CVSS: score, Vector: vec, Summary: clip(vu.Summary, 240),
			Fixed: strings.Join(fixed, " / "), Source: SourceOSV})
	}
	es, notes := topEntries(out, "OSV", DisplayName(product)+" "+ver)
	return es, notes, nil
}
