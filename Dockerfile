# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:24-slim AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npx tsc -b && npm run build

FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS go-builder
ARG TARGETOS=linux
ARG TARGETARCH=arm64
ARG VERSION=0.7.0
ARG COMMIT=none
ARG BUILD_DATE=unknown

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/embed.go ./web/embed.go
COPY --from=web-builder /src/web/dist ./web/dist

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags="-s -w -X c2ray/internal/version.Version=${VERSION} -X c2ray/internal/version.Commit=${COMMIT} -X c2ray/internal/version.BuildDate=${BUILD_DATE}" \
    -o /out/c2ray ./cmd/c2ray

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    tzdata \
    iproute2 \
    iptables \
    nftables \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=go-builder /out/c2ray /usr/local/bin/c2ray
RUN chmod +x /usr/local/bin/c2ray

ENV C2RAY_DATA_DIR=/data \
    C2RAY_LISTEN=:2017

VOLUME ["/data"]
EXPOSE 2017 1088 1089

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:2017/api/v1/health >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/c2ray"]
