.PHONY: web build build-arm64 test dev clean

VERSION ?= 0.1.0-dev
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS  = -s -w -X c2ray/internal/version.Version=$(VERSION) -X c2ray/internal/version.Commit=$(COMMIT)

web:
	cd web && npm install && npm run build

build: web
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/c2ray ./cmd/c2ray

build-arm64: web
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/c2ray-linux-arm64 ./cmd/c2ray

test:
	go test -v ./...

dev:
	C2RAY_DEV=true go run ./cmd/c2ray

clean:
	rm -rf bin data data-smoke web/dist
