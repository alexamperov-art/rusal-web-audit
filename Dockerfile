# syntax=docker/dockerfile:1
# РУСАЛ-веб-аудит: статический бинарник (CGO выключен), Web UI встроен через go:embed.

FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/audit ./cmd/audit

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -S audit && adduser -S -G audit -H -h /data audit \
 && mkdir -p /data && chown audit:audit /data
COPY --from=build /out/audit /usr/local/bin/audit
USER audit
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s CMD wget -qO /dev/null http://127.0.0.1:8080/api/config || exit 1
ENTRYPOINT ["/usr/local/bin/audit"]
CMD ["-web", "0.0.0.0:8080", "-web-allow-remote", "-out", "/data"]
