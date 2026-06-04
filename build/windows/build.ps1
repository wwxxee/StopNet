param(
    [string]$Output = "dist\\StopNet.exe"
)

$ErrorActionPreference = "Stop"
$env:GOCACHE = Join-Path (Get-Location) ".gocache"
$env:GOMODCACHE = Join-Path (Get-Location) ".gomodcache"
$resourceOutput = ".\cmd\stopnet\resource.syso"
$resourceTemp = ".\resource.syso"

Write-Host "Build StopNet for Windows"
Write-Host "1. Ensure cmd/stopnet/resource.syso exists"
Write-Host "2. Build the executable as a GUI release binary"

if (-not (Test-Path $resourceOutput)) {
    $goversioninfo = Get-Command goversioninfo -ErrorAction SilentlyContinue
    if (-not $goversioninfo) {
        $gopath = (go env GOPATH).Trim()
        $candidate = Join-Path $gopath "bin\\goversioninfo.exe"
        if (Test-Path $candidate) {
            $goversioninfo = @{ Source = $candidate }
        }
    }

    if (-not $goversioninfo) {
        throw "goversioninfo is not installed. Run: go install github.com/josephspurrier/goversioninfo/cmd/goversioninfo@latest"
    }

    Write-Host "Generating resource.syso from build/windows/app.manifest"
    & $goversioninfo.Source -skip-versioninfo -manifest .\build\windows\app.manifest -o $resourceTemp
    if (-not (Test-Path $resourceTemp)) {
        throw "temporary resource.syso generation failed."
    }
    Copy-Item $resourceTemp $resourceOutput -Force
}

if (-not (Test-Path $resourceOutput)) {
    throw "resource.syso generation failed."
}

New-Item -ItemType Directory -Force (Split-Path -Parent $Output) | Out-Null
go build -ldflags="-H windowsgui -X main.BuildMode=release" -o $Output .\cmd\stopnet
