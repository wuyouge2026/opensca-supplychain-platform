# RuleHub Windows 部署脚本（裸机 Python 模式）
#
# 用法（PowerShell）：
#   .\scripts\install.ps1                                  # 交互默认：生成 Token + venv + 自检
#   .\scripts\install.ps1 -Port 8400 -DataDir D:\rulehub\data
#   .\scripts\install.ps1 -AdminToken <token> -ReaderToken <token>
#
# 完成后输出启动命令；服务以前台方式运行（生产建议用 NSSM/计划任务托管，
# 或改用 Docker 模式：docker compose -f docker-compose.rulehub.yml up -d）。
[CmdletBinding()]
param(
    [int]$Port = 8300,
    [string]$DataDir = ".\data",
    [string]$AdminToken = "",
    [string]$ReaderToken = "",
    [string]$Python = "python"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent (Resolve-Path $PSCommandPath).Path)

Write-Host "== RuleHub 安装（裸机 Python 模式）==" -ForegroundColor Cyan
Write-Host "根目录: $root"

# 1. Python 版本检查
$ver = & $Python -c "import sys; print('%d.%d' % sys.version_info[:2])"
if (-not $ver) { throw "未找到 python，请安装 Python >= 3.10 或用 -Python 指定解释器" }
$major, $minor = $ver.Split('.')
if ([int]$major -lt 3 -or ([int]$major -eq 3 -and [int]$minor -lt 10)) {
    throw "Python $ver 过低（需要 >= 3.10）"
}
Write-Host "[1/5] Python $ver OK"

# 2. 生成 Token（未提供时）
if (-not $AdminToken) { $AdminToken = & $Python (Join-Path $root "scripts\make_token.py") }
if (-not $ReaderToken) { $ReaderToken = & $Python (Join-Path $root "scripts\make_token.py") }
Write-Host "[2/5] Token 已生成"

# 3. 写 .env
$envFile = Join-Path $root ".env"
@"
RULEHUB_TOKENS=admin:$AdminToken,scanner:$ReaderToken
RULEHUB_PORT=$Port
RULEHUB_DATA_DIR=$DataDir
RULEHUB_KEEP_VERSIONS=5
RULEHUB_MAX_UPLOAD_MB=2048
RULEHUB_MAX_DOWNLOAD_MB=2048
RULEHUB_JOB_STALE_SECONDS=3600
"@ | Set-Content -Path $envFile -Encoding utf8
Write-Host "[3/5] .env 已写入: $envFile"

# 4. venv + 依赖
$venvDir = Join-Path $root ".venv"
if (-not (Test-Path $venvDir)) {
    & $Python -m venv $venvDir
}
$pip = Join-Path $venvDir "Scripts\pip.exe"
& $pip install --quiet -r (Join-Path $root "requirements.txt")
Write-Host "[4/5] 依赖已安装（.venv）"

# 5. 自检
$pyExe = Join-Path $venvDir "Scripts\python.exe"
& $pyExe (Join-Path $root "scripts\preflight_check.py") -Port $Port -DataDir $DataDir
if ($LASTEXITCODE -ne 0) { throw "preflight 未通过，请修复后再启动" }
Write-Host "[5/5] 自检通过"

Write-Host ""
Write-Host "================ 部署完成 ================" -ForegroundColor Green
Write-Host "管理页:    http://127.0.0.1:$Port/admin"
Write-Host "API 文档:  http://127.0.0.1:$Port/api/v1/docs"
Write-Host "admin Token:  $AdminToken"
Write-Host "reader Token: $ReaderToken"
Write-Host "（已写入 $envFile，请妥善保管；本窗口日志建议关闭回显）"
Write-Host ""
Write-Host "启动服务:"
Write-Host "  cd $root"
Write-Host "  .\.venv\Scripts\python.exe -m rulehub serve --port $Port"
Write-Host ""
Write-Host "组件节点接入（在检测组件所在机器）:"
Write-Host "  python -m rulehub_client update --hub http://<本机IP>:$Port --token $ReaderToken --root <libpack目录>"
