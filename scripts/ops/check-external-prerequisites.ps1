# OpenSCA 切流栈外部前提检查
#
# 用法：
#   pwsh -File scripts/ops/check-external-prerequisites.ps1
#   pwsh -File scripts/ops/check-external-prerequisites.ps1 -Strict
#
# 只读检查：不修改容器/配置，不打印任何密钥值。
[CmdletBinding()]
param(
    [switch]$Strict
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $repoRoot

$envMap = @{}
$envFile = Join-Path $repoRoot '.env'
if (Test-Path $envFile) {
    Get-Content $envFile | ForEach-Object {
        if ($_ -match '^([A-Z0-9_]+)=(.*)$') {
            $envMap[$matches[1]] = $matches[2].Trim('"').Trim("'")
        }
    }
}

$script:warnings = 0
$script:failures = 0
function Add-Check {
    param([string]$Name, [string]$Status, [string]$Detail)
    $color = switch ($Status) {
        'OK'   { 'Green' }
        'WARN' { 'Yellow' }
        'FAIL' { 'Red' }
        default { 'Gray' }
    }
    Write-Host ("[{0,-4}] {1}: {2}" -f $Status, $Name, $Detail) -ForegroundColor $color
    if ($Status -eq 'WARN') { $script:warnings++ }
    if ($Status -eq 'FAIL') { $script:failures++ }
}

# 1) 容器运行态
try {
    $ps = docker ps --format '{{.Names}}|{{.Status}}'
    $running = @{}
    foreach ($line in $ps) {
        $parts = $line -split '\|', 2
        if ($parts.Count -eq 2) { $running[$parts[0]] = $parts[1] }
    }
    $required = @('opensca-opensca-go-1', 'opensca-spring-api', 'opensca-ai', 'opensca-doc', 'opensca-redis', 'opensca-mysql', 'opensca-minio', 'opensca-web')
    $missing = @($required | Where-Object { -not $running.ContainsKey($_) -or $running[$_] -notmatch 'healthy' })
    if ($missing.Count -eq 0) { Add-Check 'containers' 'OK' 'Go/Spring/sidecar/依赖容器均 healthy' }
    else { Add-Check 'containers' 'FAIL' ("未 healthy: " + ($missing -join ', ')) }
    $legacyUp = @('opensca-api', 'opensca-worker', 'opensca-beat' | Where-Object { $running.ContainsKey($_) })
    if ($legacyUp.Count -eq 0) { Add-Check 'legacy-stack' 'OK' '旧 api/worker/beat 未运行' }
    else { Add-Check 'legacy-stack' 'WARN' ("旧栈仍在运行，避免与 Go 栈同时写共享卷: " + ($legacyUp -join ', ')) }
    if ($running.ContainsKey('opensca-training-worker')) {
        Add-Check 'training-worker' 'OK' '容器运行中（仅表示 Celery 存活，不等价于训练依赖已安装）'
    } else {
        Add-Check 'training-worker' 'WARN' '未运行（训练作业不会被执行）'
    }
} catch {
    Add-Check 'containers' 'FAIL' "docker 不可用或查询失败: $($_.Exception.Message)"
}

# 2) 情报源凭据（只报告是否配置，不输出值）
if ($envMap['GITHUB_TOKEN']) {
    Add-Check 'GITHUB_TOKEN' 'OK' '已配置（活动度/情报采集使用认证配额）'
} else {
    Add-Check 'GITHUB_TOKEN' 'WARN' '未配置：活动度刷新匿名限流 60/h，已自动限制单次最多 10 个仓库'
}
if ($envMap['NVD_API_KEY']) {
    Add-Check 'NVD_API_KEY' 'OK' '已配置'
} else {
    Add-Check 'NVD_API_KEY' 'WARN' '未配置：NVD 匿名限速 5 次/30 秒（不阻断扫描）'
}

# 3) 模型目录与 ONNX 可用性（优先检查共享卷微调产物 onnx/model.onnx）
$modelDir = $envMap['OPENSCA_MODEL_DIR']
if (-not $modelDir) { $modelDir = 'D:/Thinkpad/Desktop/新的/供应链/chinese-roberta-wwm-ext' }
$ftOnnx = ''
$configuredModel = ''
try { $configuredModel = ((docker exec opensca-opensca-go-1 python3 -c "import json; print(json.load(open('/app/data/system_config.json')).get('ai_model_path','') or '')" 2>$null) | Out-String).Trim() } catch { }
if ($configuredModel) {
    try {
        $exists = ((docker exec opensca-ai sh -c "test -f '$configuredModel/onnx/model.onnx' && echo yes" 2>$null) | Out-String).Trim()
        if ($exists -eq 'yes') { $ftOnnx = "$configuredModel/onnx/model.onnx" }
    } catch { }
}
if (-not $ftOnnx) {
    try { $ftOnnx = ((docker exec opensca-ai sh -c 'find /app/data/models -maxdepth 4 -path "*/onnx/model.onnx" 2>/dev/null | head -1' 2>$null) | Out-String).Trim() } catch { }
}
if ($ftOnnx) {
    Add-Check 'ai-model' 'OK' "已发现共享卷模型 ONNX: $ftOnnx"
} elseif (Test-Path $modelDir) {
    $onnx = @(Get-ChildItem -Path $modelDir -Recurse -Depth 2 -Filter '*.onnx' -ErrorAction SilentlyContinue | Select-Object -First 1)
    if ($onnx.Count -gt 0) {
        Add-Check 'ai-model' 'OK' ("模型目录存在且含 ONNX: " + $onnx[0].FullName)
    } else {
        Add-Check 'ai-model' 'WARN' "$modelDir 仅含 PyTorch/TF/Flax 权重、无 ONNX；需 torch 或导出 ONNX（全局 AI 当前关闭，不阻断扫描）"
    }
} else {
    Add-Check 'ai-model' 'WARN' "模型目录不存在: $modelDir"
}

# 4) sidecar 推理依赖与训练依赖
try {
    $aiDeps = docker exec opensca-ai python3 -c "import importlib.util; print('onnxruntime=' + str(bool(importlib.util.find_spec('onnxruntime'))), 'onnx=' + str(bool(importlib.util.find_spec('onnx'))), 'torch=' + str(bool(importlib.util.find_spec('torch'))), 'transformers=' + str(bool(importlib.util.find_spec('transformers'))))" 2>&1
    if ($LASTEXITCODE -eq 0) {
        if ("$aiDeps" -match 'onnxruntime=True' -and "$aiDeps" -match 'torch=True' -and "$aiDeps" -match 'transformers=True') { Add-Check 'ai-sidecar-deps' 'OK' "$aiDeps" }
        else { Add-Check 'ai-sidecar-deps' 'WARN' "$aiDeps" }
    } else {
        Add-Check 'ai-sidecar-deps' 'WARN' "检查失败: $aiDeps"
    }
} catch { Add-Check 'ai-sidecar-deps' 'WARN' "检查异常: $($_.Exception.Message)" }

try {
    $trainDeps = docker exec opensca-training-worker python -c "import importlib.util; print('torch=' + str(bool(importlib.util.find_spec('torch'))), 'datasets=' + str(bool(importlib.util.find_spec('datasets'))))" 2>&1
    if ($LASTEXITCODE -eq 0) {
        if ("$trainDeps" -match 'torch=True' -and "$trainDeps" -match 'datasets=True') {
            Add-Check 'training-deps' 'OK' "$trainDeps"
        } else {
            Add-Check 'training-deps' 'WARN' "$trainDeps（训练作业会如实失败；如需训练请按 INSTALL_TRAINING_DEPS=true 重建镜像）"
        }
    } else {
        Add-Check 'training-deps' 'WARN' "检查失败: $trainDeps"
    }
} catch { Add-Check 'training-deps' 'WARN' "检查异常: $($_.Exception.Message)" }

# 5) Redis 持久化/内存与暴露面
try {
    $aof = (docker exec opensca-redis redis-cli INFO persistence 2>$null | Select-String -Pattern '^aof_enabled:' | ForEach-Object { $_.Line.Trim() })
    $maxMem = (docker exec opensca-redis redis-cli CONFIG GET maxmemory 2>$null | Select-Object -Last 1)
    $policy = (docker exec opensca-redis redis-cli CONFIG GET maxmemory-policy 2>$null | Select-Object -Last 1)
    $ports = (docker port opensca-redis 2>&1 | Out-String).Trim()
    if ($aof -match '1' -and $maxMem -and $policy -eq 'noeviction') {
        Add-Check 'redis-config' 'OK' "$aof, maxmemory=$maxMem, policy=$policy"
    } else {
        Add-Check 'redis-config' 'WARN' "aof=$aof maxmemory=$maxMem policy=$policy"
    }
    if ([string]::IsNullOrWhiteSpace($ports)) { Add-Check 'redis-exposure' 'OK' '未向宿主机发布端口（仅内部网络）' }
    else { Add-Check 'redis-exposure' 'WARN' "已发布宿主机端口: $ports" }
} catch { Add-Check 'redis-config' 'WARN' "检查异常: $($_.Exception.Message)" }

# 6) Go 健康检查（含 Redis Ping）
try {
    $health = (docker exec opensca-opensca-go-1 curl -fsS --max-time 3 http://localhost:8000/health 2>&1 | Out-String).Trim()
    if ($health -match '"status":"ok"') { Add-Check 'opensca-go-health' 'OK' $health }
    else { Add-Check 'opensca-go-health' 'FAIL' $health }
} catch { Add-Check 'opensca-go-health' 'FAIL' "健康检查异常: $($_.Exception.Message)" }

Write-Host ""
Write-Host ("检查完成：warnings={0}, failures={1}" -f $script:warnings, $script:failures)
if ($Strict -and ($script:warnings -gt 0 -or $script:failures -gt 0)) { exit 1 }
if ($script:failures -gt 0) { exit 1 }
exit 0
