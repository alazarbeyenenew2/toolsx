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
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/toolsx-api ./cmd/api

# --- jadx (optional Java source view for the APK analyzer) ------------------
# Downloaded in its own stage so the build tools do not reach the final image.
# Remove this stage and the COPY below (and unset WSW_APK_JADX_PATH) to slim the
# image by ~30 MB; the APK analyzer still works without a Java source view.
FROM alpine:3.22 AS jadx
ARG JADX_VERSION=1.5.0
RUN apk add --no-cache unzip wget \
 && wget -q -O /tmp/jadx.zip "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
 && unzip -q /tmp/jadx.zip -d /opt/jadx && rm /tmp/jadx.zip

# --- runtime ----------------------------------------------------------------
FROM alpine:3.22
# openjdk-jre-headless is required only by jadx; drop it with the jadx stage.
# tcpdump backs the Packet Analyzer's live capture: it gets only cap_net_raw
# (in Docker's default set) so the API itself can keep running unprivileged.
RUN apk add --no-cache ca-certificates openjdk17-jre-headless tcpdump libcap-setcap \
 && setcap cap_net_raw+eip /usr/bin/tcpdump && adduser -D -H -u 10001 wsw \
 && mkdir -p /app/data/apk /app/data/pcap && chown -R wsw:wsw /app/data && chmod 700 /app/data
WORKDIR /app
COPY --from=api /out/toolsx-api /app/toolsx-api
COPY --from=web /web/dist /app/web
COPY --from=jadx /opt/jadx /opt/jadx
USER wsw
EXPOSE 8090 8081
ENV WSW_SERVER_ADDR=0.0.0.0:8090 WSW_SERVER_STATIC_DIR=/app/web WSW_PROXY_CA_DIR=/app/data/ca \
    WSW_APK_DATA_DIR=/app/data/apk WSW_PCAP_DATA_DIR=/app/data/pcap WSW_APK_JADX_PATH=/opt/jadx/bin/jadx
ENTRYPOINT ["/app/toolsx-api"]
