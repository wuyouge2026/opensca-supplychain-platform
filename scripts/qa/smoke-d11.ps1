# D11 接入链路冒烟（容器内训练 + 落盘 + 验证 + 撤回）
# 说明：宿主 venv 无 numpy/sklearn，故在扫描器容器内用同镜像依赖训练（数据由 stdin 传入），
# 产物 copy 到检测器默认路径（该路径就是容器内 /app/opensca_scanner/core/nlp/models/）。
$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
$repo = (Get-Item (Join-Path $here '..\..')).FullName       # scripts/qa -> opensca
$modelHost = Join-Path $repo 'opensca_scanner\opensca_scanner\core\nlp\models\fp_detector.pkl'
$train = Join-Path $here 'train_in_container.py'

Write-Output '=== 1) 重启扫描器容器（加载新的检测器解析代码） ==='
docker restart opensca-api 2>&1 | Out-Null
Start-Sleep -Seconds 14

Write-Output '=== 2) 取标注样本（宿主侧走 mysql） ==='
Set-Location $here
& pwsh -NoProfile -File (Join-Path $here 'with-env.ps1') export_samples.py 2>&1 | Select-Object -Last 3
$samples = Get-Content (Join-Path $here 'fp-samples.json') -Raw -Encoding UTF8
Write-Output ("样本 JSON 长度: " + $samples.Length)

Write-Output '=== 3) 容器内训练（同镜像依赖）并落到 /tmp ==='
@'
import json, sys
from pathlib import Path
sys.path.insert(0, "/app")
from opensca_scanner.core.nlp.false_positive_detector import FalsePositiveDetector
samples = json.load(sys.stdin)
findings = [s["finding"] for s in samples]
labels = [s["label"] for s in samples]
det = FalsePositiveDetector()
acc = det.train(findings, labels)
path = det.save_model("/tmp/fp_detector.pkl")
print(f"TRAIN_OK acc={acc:.3f} samples={len(samples)} -> {path}")
'@ | Set-Content -Encoding UTF8 $train
$samples | docker exec -i opensca-api python $train 2>&1 | Select-Object -Last 3
Write-Output "TRAIN_EXIT=$LASTEXITCODE"

Write-Output '=== 4) 产物 copy 到检测器默认路径 ==='
New-Item -ItemType Directory -Force -Path (Split-Path $modelHost -Parent) | Out-Null
docker cp opensca-api:/tmp/fp_detector.pkl $modelHost 2>&1 | Select-Object -Last 1
docker cp opensca-api:/tmp/fp_detector.pkl.sha256 ($modelHost + '.sha256') 2>&1 | Select-Object -Last 1
Write-Output ("模型文件: " + (Test-Path $modelHost) + " / 校验文件: " + (Test-Path ($modelHost + '.sha256')))

Write-Output '=== 5) 接口验证（应变为 source=ml） ==='
Copy-Item (Join-Path $here 'smoke_fp_wiring.py') (Join-Path $here 'smoke_once.py') -Force
(Get-Content (Join-Path $here 'smoke_once.py') -Raw) -replace '(?s)# 1\) 用现有 23 条标注.*?print\(f"\\n=== 1\).*?\)', 'pass' | Set-Content -Encoding UTF8 (Join-Path $here 'smoke_once.py')
& pwsh -NoProfile -File (Join-Path $here 'with-env.ps1') smoke_once.py 2>&1 | Select-Object -First 8

Write-Output '=== 6) 撤回冒烟模型并复查 ==='
Remove-Item $modelHost, ($modelHost + '.sha256') -Force -ErrorAction SilentlyContinue
Write-Output ("撤回后仍存在: " + (Test-Path $modelHost))
docker exec opensca-api rm -f /tmp/fp_detector.pkl /tmp/fp_detector.pkl.sha256 2>&1 | Out-Null
& pwsh -NoProfile -File (Join-Path $here 'with-env.ps1') smoke_once.py 2>&1 | Select-Object -First 6
Write-Output 'SMOKE_DONE'
