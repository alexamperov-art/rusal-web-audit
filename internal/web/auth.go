package web

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// MinTokenLen — минимальная длина токена доступа к Web UI при доступе из сети.
const MinTokenLen = 16

// ValidateAuth проверяет сочетание «доступ из сети / токен»: при allowRemote токен обязателен и не короче MinTokenLen.
// Токен, заданный без allowRemote (loopback), тоже проверяется на длину, но не обязателен.
func ValidateAuth(allowRemote bool, token string) error {
	if token == "" {
		if allowRemote {
			return errors.New("-web-allow-remote требует токен доступа: задайте -web-token или переменную окружения AUDIT_WEB_TOKEN (не короче " + fmt.Sprint(MinTokenLen) + " символов)")
		}
		return nil
	}
	if len(token) < MinTokenLen {
		return fmt.Errorf("токен доступа слишком короткий: нужно не менее %d символов", MinTokenLen)
	}
	return nil
}

func tokenEqual(a, b string) bool {
	ha, hb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// authorized: токен допустим в «Authorization: Bearer <токен>» или в пароле «Authorization: Basic» (логин любой;
// браузер сам запоминает Basic-учётные данные после диалога входа и шлёт их со всеми запросами интерфейса).
func authorized(r *http.Request, token string) bool {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return tokenEqual(strings.TrimSpace(h[7:]), token)
	}
	if _, pass, ok := r.BasicAuth(); ok {
		return tokenEqual(pass, token)
	}
	return false
}

func denyAuth(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="rusal-web-audit", charset="UTF-8"`)
	writeErr(w, http.StatusUnauthorized, "требуется токен доступа (Authorization: Bearer <токен> или пароль Basic)")
}
