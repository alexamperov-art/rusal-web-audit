package web

import (
	"embed"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

//go:embed static/index.html static/app.js static/app.css
var staticFS embed.FS

// Ограничения HTTP-уровня.
const (
	DefaultMaxBodyBytes = 2 << 20 // 2 МиБ: тело POST (JSON или multipart с файлом целей)
	maxMultipartMemory  = 1 << 20
	uiHeader            = "X-Audit-UI" // обязательный заголовок для POST (защита от CSRF с чужих страниц)
)

const (
	uiCSP     = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	reportCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox"
)

// ServerOptions — параметры HTTP-обработчика.
type ServerOptions struct {
	Token        string // непустой — все маршруты, кроме /healthz, требуют токен (Bearer или пароль Basic); при AllowRemote обязателен
	AllowRemote  bool   // false — принимаются только запросы с loopback-заголовком Host (защита от DNS rebinding)
	MaxBodyBytes int64  // 0 — DefaultMaxBodyBytes
}

type server struct {
	m    *RunManager
	opts ServerOptions
}

// NewHandler возвращает http.Handler Web UI поверх RunManager.
func NewHandler(m *RunManager, o ServerOptions) http.Handler {
	if o.MaxBodyBytes <= 0 {
		o.MaxBodyBytes = DefaultMaxBodyBytes
	}
	s := &server{m: m, opts: o}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.static("static/index.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /static/app.js", s.static("static/app.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /static/app.css", s.static("static/app.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /api/config", s.handleConfig)
	mux.HandleFunc("GET /api/runs", s.handleList)
	mux.HandleFunc("POST /api/runs", s.handleCreate)
	mux.HandleFunc("GET /api/runs/{id}", s.handleGet)
	mux.HandleFunc("POST /api/runs/{id}/cancel", s.handleCancel)
	mux.HandleFunc("GET /api/runs/{id}/files/{name}", s.handleFile)
	mux.HandleFunc("GET /api/diff", s.handleDiff)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	return s.middleware(mux)
}

func (s *server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", uiCSP)
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		// Аутентификация: /healthz открыт (только «ok»), остальное — по токену. Доступ из сети без токена не обслуживается вовсе.
		if r.URL.Path != "/healthz" {
			if s.opts.AllowRemote && s.opts.Token == "" {
				writeErr(w, http.StatusForbidden, "доступ из сети без токена запрещён (задайте -web-token / AUDIT_WEB_TOKEN)")
				return
			}
			if s.opts.Token != "" && !authorized(r, s.opts.Token) {
				denyAuth(w)
				return
			}
		}
		// Защита от DNS rebinding: при loopback-привязке принимаем только loopback-имена в Host.
		if !s.opts.AllowRemote {
			host := r.Host
			if hh, _, err := net.SplitHostPort(host); err == nil {
				host = hh
			}
			if !isLoopbackHost(host) {
				writeErr(w, http.StatusForbidden, "недопустимый заголовок Host (интерфейс доступен только через localhost/127.0.0.1)")
				return
			}
		}
		// Path traversal: «..», закодированные точки/слэши и обратные слэши отвергаются до маршрутизации.
		raw := strings.ToLower(r.RequestURI)
		if i := strings.IndexByte(raw, '?'); i >= 0 {
			raw = raw[:i]
		}
		if strings.Contains(raw, "..") || strings.Contains(raw, "%2e") || strings.Contains(raw, "%2f") ||
			strings.Contains(raw, "%5c") || strings.Contains(raw, "\\") || strings.Contains(r.URL.Path, "..") {
			writeErr(w, http.StatusBadRequest, "недопустимый путь")
			return
		}
		if r.Method == http.MethodPost {
			if r.Header.Get(uiHeader) != "1" {
				writeErr(w, http.StatusForbidden, "отсутствует заголовок "+uiHeader+": запрос не из интерфейса")
				return
			}
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, s.opts.MaxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) static(name, ctype string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := staticFS.ReadFile(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(b)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *server) handleConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.m.Config())
}

func (s *server) handleList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"runs": s.m.List(), "active": s.m.ActiveID()})
}

type runView struct {
	*Run
	Active  bool            `json:"active"`
	Summary json.RawMessage `json:"summary,omitempty"`
}

func (s *server) view(r *Run) runView {
	v := runView{Run: r, Active: s.m.ActiveID() == r.ID}
	if !v.Active {
		v.Summary = s.m.Summary(r.ID)
	}
	return v
}

func (s *server) handleGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !runIDRe.MatchString(id) {
		writeErr(w, http.StatusBadRequest, errName.Error())
		return
	}
	run, ok := s.m.Get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, errNoRun.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.view(run))
}

func (s *server) handleCancel(w http.ResponseWriter, r *http.Request) {
	switch err := s.m.Cancel(r.PathValue("id")); {
	case err == nil:
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "canceling"})
	case errors.Is(err, errName):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, errNoRun):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeErr(w, http.StatusConflict, err.Error())
	}
}

// jsonRunRequest — тело POST /api/runs в формате JSON. Неизвестные поля (в т.ч. ca_file) отвергаются.
type jsonRunRequest struct {
	URLs             string   `json:"urls"`
	Format           string   `json:"format"`
	RPS              *float64 `json:"rps"`
	Ports            string   `json:"ports"`
	ModuleTimeoutSec int      `json:"module_timeout_sec"`
	Checks           []string `json:"checks"`
	CVE              *bool    `json:"cve"`
	CVEOnline        bool     `json:"cve_online"`
	RetryOf          string   `json:"retry_of"`
}

const caFromCLI = "ca_file задаётся только флагом -ca-file при запуске сервера; передавать путь из браузера нельзя"

func tooLarge(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe)
}

func (s *server) parseRequest(r *http.Request) (RunRequest, int, string) {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch mt {
	case "application/json":
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var jr jsonRunRequest
		if err := dec.Decode(&jr); err != nil {
			if tooLarge(err) {
				return RunRequest{}, http.StatusRequestEntityTooLarge, "тело запроса слишком большое"
			}
			if strings.Contains(err.Error(), "ca_file") {
				return RunRequest{}, http.StatusBadRequest, caFromCLI
			}
			return RunRequest{}, http.StatusBadRequest, "некорректный JSON: " + err.Error()
		}
		return RunRequest{URLs: jr.URLs, URLsFormat: jr.Format, RPS: jr.RPS, Ports: jr.Ports, ModuleTimeoutSec: jr.ModuleTimeoutSec,
			Checks: jr.Checks, CVE: jr.CVE, CVEOnline: jr.CVEOnline, RetryOf: jr.RetryOf}, 0, ""
	case "multipart/form-data":
		if err := r.ParseMultipartForm(maxMultipartMemory); err != nil {
			if tooLarge(err) {
				return RunRequest{}, http.StatusRequestEntityTooLarge, "тело запроса слишком большое"
			}
			return RunRequest{}, http.StatusBadRequest, "некорректная форма: " + err.Error()
		}
		defer r.MultipartForm.RemoveAll()
		f := r.MultipartForm.Value
		get := func(k string) string {
			if v := f[k]; len(v) > 0 {
				return strings.TrimSpace(v[0])
			}
			return ""
		}
		if _, ok := f["ca_file"]; ok {
			return RunRequest{}, http.StatusBadRequest, caFromCLI
		}
		if _, ok := r.MultipartForm.File["ca_file"]; ok {
			return RunRequest{}, http.StatusBadRequest, caFromCLI
		}
		req := RunRequest{URLs: get("urls"), URLsFormat: get("format"), Ports: get("ports"), RetryOf: get("retry_of")}
		if v := get("rps"); v != "" {
			x, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return RunRequest{}, http.StatusBadRequest, "rps: не число"
			}
			req.RPS = &x
		}
		if v := get("module_timeout_sec"); v != "" {
			x, err := strconv.Atoi(v)
			if err != nil {
				return RunRequest{}, http.StatusBadRequest, "module_timeout_sec: не целое число"
			}
			req.ModuleTimeoutSec = x
		}
		for _, v := range f["checks"] {
			for _, c := range strings.Split(v, ",") {
				if c = strings.TrimSpace(c); c != "" {
					req.Checks = append(req.Checks, c)
				}
			}
		}
		if v := get("cve"); v != "" {
			b := v == "true" || v == "1" || v == "on"
			req.CVE = &b
		}
		v := get("cve_online")
		req.CVEOnline = v == "true" || v == "1" || v == "on"
		if fhs := r.MultipartForm.File["file"]; len(fhs) > 0 {
			fh := fhs[0]
			fd, err := fh.Open()
			if err != nil {
				return RunRequest{}, http.StatusBadRequest, "файл: " + err.Error()
			}
			data, err := io.ReadAll(fd)
			fd.Close()
			if err != nil {
				return RunRequest{}, http.StatusBadRequest, "файл: " + err.Error()
			}
			req.FileName, req.FileData = fh.Filename, data
		}
		return req, 0, ""
	}
	return RunRequest{}, http.StatusUnsupportedMediaType, "ожидается application/json или multipart/form-data"
}

func (s *server) handleCreate(w http.ResponseWriter, r *http.Request) {
	req, code, msg := s.parseRequest(r)
	if code != 0 {
		writeErr(w, code, msg)
		return
	}
	run, err := s.m.Start(req)
	if err != nil {
		var ve *ValidationError
		switch {
		case errors.As(err, &ve):
			writeErr(w, http.StatusBadRequest, ve.Msg)
		case errors.Is(err, errBusy):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusCreated, runView{Run: run, Active: true})
}

func (s *server) handleFile(w http.ResponseWriter, r *http.Request) {
	id, name := r.PathValue("id"), r.PathValue("name")
	p, err := s.m.FilePath(id, name)
	switch {
	case errors.Is(err, errName):
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusNotFound, "файл не найден")
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		writeErr(w, http.StatusNotFound, "файл не найден")
		return
	}
	h := w.Header()
	switch filepath.Ext(name) {
	case ".html":
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", reportCSP) // отчёт — статичный HTML: без скриптов, в песочнице
	case ".json":
		h.Set("Content-Type", "application/json; charset=utf-8")
	case ".md":
		h.Set("Content-Type", "text/markdown; charset=utf-8")
	}
	if r.URL.Query().Get("download") == "1" {
		h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	}
	_, _ = w.Write(b)
}
