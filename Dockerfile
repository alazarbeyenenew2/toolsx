# syntax=docker/dockerfile:1

# --- frontend ---------------------------------------------------------------
FROM node:22-alpine AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# --- backend ----------------------------------------------------------------
FROM golang:1.26-alpine AS api
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/wsw-api ./cmd/api

# --- runtime ----------------------------------------------------------------
FROM alpine:3.22
RUN apk add --no-cache ca-certificates && adduser -D -H -u 10001 wsw \
 && mkdir -p /app/data && chown wsw:wsw /app/data && chmod 700 /app/data
WORKDIR /app
COPY --from=api /out/wsw-api /app/wsw-api
COPY --from=web /web/dist /app/web
USER wsw
EXPOSE 8090 8081
ENV WSW_SERVER_ADDR=0.0.0.0:8090 WSW_SERVER_STATIC_DIR=/app/web WSW_PROXY_CA_DIR=/app/data/ca
ENTRYPOINT ["/app/wsw-api"]
