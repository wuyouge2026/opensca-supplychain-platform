<#
  OpenSCA Scanner — 生成本地自签 TLS 证书并渲染 Nginx HTTPS 配置

  默认行为（不改动当前运行中的 HTTP 配置）：
    * 在 deploy/tls/certs/ 生成 opensca.crt / opensca.key（自签，仅建议开发/内网验证）；
    * 读取 deploy/tls/nginx.tls.conf.example，把占位符 scan.example.com 替换为
      -Hostname 指定的域名，写出 deploy/tls/nginx.tls.conf；
    * 打印挂载与验证命令。实际启用需要手动执行 docker compose ... up -d web。

  生产证书：
    * 把 CA 签发的 fullchain 放到 deploy/tls/certs/opensca.crt，私钥放到
      deploy/tls/certs/opensca.key（或先用自签跑通流程后替换文件）；
    * 再用 -SkipCert -Hostname <域名> 重新渲染配置，避免覆盖真实证书。

  用法：
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\enable-tls.ps1 -Hostname scan.example.com
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\enable-tls.ps1 -Hostname scan.example.com -SkipCert
#>
[CmdletBinding()]
param(
  [string]$Hostname = 'scan.example.com',
  [int]$Days = 365,
  [string]$OutDir = '',
  [switch]$Force,
  [switch]$SkipCert
)

$ErrorActionPreference = 'Stop'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if ($Hostname.Length -gt 253 -or $Hostname -notmatch '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$') {
  throw "Hostname 不合法：${Hostname}（只允许字母、数字、点和短横线，且不能以点/短横线开头或结尾）"
}
if ($Days -lt 1 -or $Days -gt 3650) {
  throw "Days 必须在 1..3650 之间"
}

$repo = Split-Path -Parent $PSScriptRoot
$tlsDir = Join-Path $repo 'deploy\tls'
$templatePath = Join-Path $tlsDir 'nginx.tls.conf.example'
$renderedPath = Join-Path $tlsDir 'nginx.tls.conf'
if (-not (Test-Path $templatePath)) {
  throw "找不到 TLS 模板：${templatePath}"
}
if ([string]::IsNullOrWhiteSpace($OutDir)) {
  $certDir = Join-Path $tlsDir 'certs'
} else {
  $certDir = $OutDir
}
$certPath = Join-Path $certDir 'opensca.crt'
$keyPath = Join-Path $certDir 'opensca.key'

function Resolve-OpenSSL {
  $cmd = Get-Command openssl -ErrorAction SilentlyContinue
  if ($cmd -and $cmd.Source) { return $cmd.Source }
  $candidates = @(
    'C:\Program Files\Git\usr\bin\openssl.exe',
    'C:\Program Files\Git\mingw64\bin\openssl.exe',
    (Join-Path $env:LOCALAPPDATA 'Programs\Git\usr\bin\openssl.exe')
  )
  $toolchain = Join-Path $env:LOCALAPPDATA '.qax-fabric\toolchains\git'
  if (Test-Path $toolchain) {
    Get-ChildItem $toolchain -Directory -ErrorAction SilentlyContinue |
      ForEach-Object {
        $candidates += (Join-Path $_.FullName 'usr\bin\openssl.exe')
        $candidates += (Join-Path $_.FullName 'mingw64\bin\openssl.exe')
      }
  }
  $git = Get-Command git -ErrorAction SilentlyContinue
  if ($git -and $git.Source) {
    $root = Split-Path -Parent (Split-Path -Parent $git.Source)
    $candidates += (Join-Path $root 'usr\bin\openssl.exe')
    $candidates += (Join-Path $root 'mingw64\bin\openssl.exe')
  }
  foreach ($c in $candidates) {
    if ($c -and (Test-Path $c)) { return $c }
  }
  return $null
}

if (-not (Test-Path $certDir)) {
  New-Item -ItemType Directory -Path $certDir -Force | Out-Null
}
$hasCert = Test-Path $certPath
$hasKey = Test-Path $keyPath
if ($hasCert -xor $hasKey) {
  throw "证书与私钥只存在一个（cert=$hasCert, key=$hasKey）。请先清理 ${certDir} 下的残留，或加 -Force 重新生成。"
}

if ($SkipCert) {
  if (-not ($hasCert -and $hasKey)) {
    throw "指定了 -SkipCert，但 ${certDir} 下缺少 opensca.crt / opensca.key。请先放入真实证书，或去掉 -SkipCert 生成自签证书。"
  }
  Write-Host "保留现有证书：$certPath / $keyPath"
} elseif ($hasCert -and $hasKey -and -not $Force) {
  Write-Host "检测到已有证书，保持不覆盖（需要重新生成请加 -Force）：$certPath"
} else {
  $openssl = Resolve-OpenSSL
  if (-not $openssl) {
    throw '未找到 openssl.exe（请安装 Git for Windows，或把 openssl 加入 PATH）'
  }
  $tmpKey = "$keyPath.tmp"
  $tmpCert = "$certPath.tmp"
  Remove-Item -Force $tmpKey, $tmpCert -ErrorAction SilentlyContinue
  $prevEAP = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    & $openssl req -x509 -newkey rsa:2048 -nodes `
      -keyout $tmpKey -out $tmpCert -days $Days `
      -subj "/CN=$Hostname" -addext "subjectAltName=DNS:$Hostname" 2>&1 |
      ForEach-Object { Write-Host ([string]$_) }
    $opensslCode = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $prevEAP
  }
  if ($opensslCode -ne 0) {
    Remove-Item -Force $tmpKey, $tmpCert -ErrorAction SilentlyContinue
    throw "openssl 生成证书失败（exit $opensslCode）。请确认 Git 自带 openssl 版本支持 -addext（OpenSSL 1.1.1+）。"
  }
  Move-Item -Force $tmpKey $keyPath
  Move-Item -Force $tmpCert $certPath
  Write-Host "已生成自签证书（$Days 天）：$certPath"
}

# 渲染配置（每次执行都会重写；只替换模板占位符，不改动基础 nginx.conf）
$template = [IO.File]::ReadAllText($templatePath, (New-Object System.Text.UTF8Encoding($false)))
$rendered = $template.Replace('scan.example.com', $Hostname)
[IO.File]::WriteAllText($renderedPath, $rendered, $utf8NoBom)
Write-Host "已渲染 HTTPS 配置：$renderedPath（server_name=$Hostname）"

Write-Host ''
Write-Host '启用 HTTPS（会重建 web 容器；当前 HTTP 配置不受影响）：'
Write-Host '  docker compose -f docker-compose.yml -f deploy/tls/docker-compose.tls.yml up -d web'
if ([string]::IsNullOrWhiteSpace($OutDir)) {
  Write-Host '挂载：deploy/tls/nginx.tls.conf -> /etc/nginx/conf.d/default.conf，deploy/tls/certs -> /etc/nginx/ssl（只读）；同时映射 80/443。'
} else {
  Write-Host "注意：本次证书输出目录为 $certDir；compose 覆盖层默认挂载 deploy/tls/certs，请手动调整挂载路径或重新生成到默认目录。"
}
Write-Host ''
Write-Host '生产环境请改用受信 CA 签发的 fullchain（opensca.crt）和私钥（opensca.key）；自签证书只用于开发/内网验证。'
Write-Host '验证并切换：'
Write-Host '  curl -I http://<域名>/        # 期望 301 Location: https://...'
Write-Host '  curl -kI https://<域名>/      # 期望 200 且响应含 Strict-Transport-Security'
Write-Host '  curl -kI https://<域名>/api/health  # 期望后端健康检查可达（路径按实际部署为准）'
Write-Host '回滚到仅 HTTP：'
Write-Host '  docker compose up -d web'
