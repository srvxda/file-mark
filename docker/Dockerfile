FROM golang:1.23.4-alpine3.20 AS build
ARG CORE=ws
WORKDIR /src
COPY docker/launcher-go/ /src/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /launcher main.go
FROM alpine:3.20.3
ARG CORE=ws
ENV PORT=3000 CORE=${CORE} HOME=/app
RUN apk add --no-cache ca-certificates=20261020-r0 curl=8.14.1-r2 openssl=3.3.7-r0 && adduser -D -h /app app && mkdir -p /app/.cache && chown -R app:app /app
WORKDIR /app
COPY --from=build --chown=app:app /launcher /app/launcher
USER app
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD wget -q -O /dev/null "http://127.0.0.1:${PORT:-3000}/" || exit 1
CMD ["/app/launcher"]
