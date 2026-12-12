package web

import (
	"context"
	"time"
)

func ctxTimeout(d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	_ = cancel // таймаут освободит ресурсы сам; отмена не нужна в тестовом хелпере
	return ctx
}
