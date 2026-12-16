param(
    [ValidateSet("web", "build", "arm64", "amd64", "test", "all")]
    [string]$Task = "all"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root

function Assert-Ok($Step) {
    if ($LASTEXITCODE -ne 0) {
        throw "$Step failed with exit code $LASTEXITCODE"
    }
}

try {
    if ($Task -in @("web", "build", "arm64", "amd64", "all")) {
        Write-Host "==> Building Web UI (web/dist)..." -ForegroundColor Cyan
        Push-Location "web"
        if (-not (Test-Path "node_modules")) {
            npm install; Assert-Ok "npm install"
        }
        npx tsc -b; Assert-Ok "tsc -b"
        npm run build; Assert-Ok "vite build"
        Pop-Location
    }

    if ($Task -in @("test", "all")) {
        Write-Host "==> Running Go tests..." -ForegroundColor Cyan
        go test -v ./...; Assert-Ok "go test"
    }

    if ($Task -in @("build", "all")) {
        Write-Host "==> Building Windows binary (bin/c2ray.exe)..." -ForegroundColor Cyan
        New-Item -ItemType Directory -Force -Path "bin" | Out-Null
        $env:CGO_ENABLED = "0"
        $env:GOOS = "windows"
        $env:GOARCH = "amd64"
        go build -trimpath -ldflags="-s -w" -o "bin/c2ray.exe" ./cmd/c2ray; Assert-Ok "go build windows"
    }

    if ($Task -in @("arm64", "all")) {
        Write-Host "==> Cross-compiling Linux ARM64 binary (bin/c2ray-linux-arm64)..." -ForegroundColor Cyan
        New-Item -ItemType Directory -Force -Path "bin" | Out-Null
        $env:CGO_ENABLED = "0"
        $env:GOOS = "linux"
        $env:GOARCH = "arm64"
        go build -trimpath -ldflags="-s -w" -o "bin/c2ray-linux-arm64" ./cmd/c2ray; Assert-Ok "go build arm64"
    }

    if ($Task -in @("amd64", "all")) {
        Write-Host "==> Cross-compiling Linux AMD64 binary (bin/c2ray-linux-amd64)..." -ForegroundColor Cyan
        New-Item -ItemType Directory -Force -Path "bin" | Out-Null
        $env:CGO_ENABLED = "0"
        $env:GOOS = "linux"
        $env:GOARCH = "amd64"
        go build -trimpath -ldflags="-s -w" -o "bin/c2ray-linux-amd64" ./cmd/c2ray; Assert-Ok "go build linux-amd64"
    }

    Write-Host "==> Done." -ForegroundColor Green
}
finally {
    Remove-Item Env:GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    Pop-Location
}
