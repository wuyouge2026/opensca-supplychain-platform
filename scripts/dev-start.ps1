# Local dev launcher for the OpenSCA scanner API (Windows PowerShell).
#
# Why this script exists:
#   1. The service does NOT read .env by itself (in Docker, compose injects the
#      variables). The service is fail-closed: with OPENSCA_REQUIRE_AUTH=true and
#      no OPENSCA_JWT_SECRET it refuses to start, so a local run must load .env.
#   2. No MySQL/Redis needed locally: empty DATABASE_URL uses the JSON file store,
#      empty REDIS_URL uses the in-process queue.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/dev-start.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/dev-start.ps1 -BindHost 0.0.0.0 -Port 8000

param(
  [string]$EnvFile = (Join-Path $PSScriptRoot '..\.env'),
  [string]$BindHost = '127.0.0.1',
  [int]$Port = 8000,
  [switch]$Reload
)

$ErrorActionPreference = 'Stop'

$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$venvPython = Join-Path $projectRoot '.venv\Scripts\python.exe'
$packageDir = Join-Path $projectRoot 'opensca_scanner'

if (-not (Test-Path $venvPython)) {
  throw "Virtual env python not found: $venvPython. Create it first: python -m venv .venv; .venv\Scripts\pip install -e opensca_scanner"
}
if (-not (Test-Path $EnvFile)) {
  throw "Env file not found: $EnvFile. Copy .env.example and fill in the required secrets."
}

$injected = 0
# PowerShell 5.1 默认按 ANSI 读取无 BOM 的 UTF-8 文件，会把 .env 中的中文解码成乱码，
# 从而使 OPENSCA_USERS 这类含中文的 JSON 环境变量失效（服务报“不是合法 JSON”）。
foreach ($raw in (Get-Content -Path $EnvFile -Encoding UTF8)) {
  $line = $raw.Trim()
  if ($line.Length -eq 0) { continue }
  if ($line.StartsWith('#')) { continue }
  $idx = $line.IndexOf('=')
  if ($idx -lt 1) { continue }
  $key = $line.Substring(0, $idx).Trim()
  $value = $line.Substring($idx + 1).Trim()
  [Environment]::SetEnvironmentVariable($key, $value, 'Process')
  $injected = $injected + 1
}

# Local run has no MySQL/Redis: empty values select the JSON store and in-process queue.
if (-not $env:DATABASE_URL) { $env:DATABASE_URL = '' }
if (-not $env:REDIS_URL) { $env:REDIS_URL = '' }
if (-not $env:OUTPUT_DIR) { $env:OUTPUT_DIR = (Join-Path $projectRoot 'output') }
if (-not $env:DATA_DIR) { $env:DATA_DIR = (Join-Path $projectRoot 'data') }

Write-Host ("[dev] injected {0} variables from {1}" -f $injected, $EnvFile)
Write-Host ("[dev] OPENSCA_REQUIRE_AUTH={0} OPENSCA_ENABLE_MOCK_DATA={1}" -f $env:OPENSCA_REQUIRE_AUTH, $env:OPENSCA_ENABLE_MOCK_DATA)
Write-Host ("[dev] listening on http://{0}:{1}  (Swagger UI at /docs)" -f $BindHost, $Port)

Set-Location $packageDir
$uvicornArgs = @('-m', 'uvicorn', 'opensca_scanner.service.fastapi_app:app', '--host', $BindHost, '--port', $Port)
if ($Reload) { $uvicornArgs += '--reload' }
& $venvPython @uvicornArgs