# D11 冒烟（修正版）：BOM-free 样本传递 + 容器内训练 + 落盘到检测器默认路径 + 验证 + 撤回
#
# 为什么在容器内训练：宿主 .venv 没有 numpy/sklearn，而扫描器镜像内具备完整推理/训练依赖；
# 为什么用文件传递样本：PowerShell 管道对原生命令 stdin 会加 BOM，容器内 json.load 会失败。
$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
$repo = (Get-Item (Join-Path $here '..\..')).FullName
$modelHost = Join-Path $repo 'opensca_scanner\opensca_scanner\core\nlp\models\fp_detector.pkl'
$trainHost = Join-Path $here 'train_in_container.py'
$samplesHost = Join-Path $here 'fp-samples.json'

Set-Content -Encoding UTF8 $trainHost -Value @'
import json, sys
sys.path.insert(0, "/app")
from opensca_scanner.core.nlp.false_positive_detector import FalsePositiveDetector
with open("/tmp/fp-samples.json", encoding="utf-8-sig") as fh:
    samples = json.load(fh)
det = FalsePositiveDetector()
acc = det.train([s["finding"] for s in samples], [s["label"] for s in samples])
print(f"TRAIN_OK acc={acc:.3f} samples={len(samples)} -> {det.save_model('/tmp/fp_detector.pkl')}")
'@
docker cp $trainHost opensca-api:/tmp/train_fp.py 2>&1 | Out-Null
docker cp $samplesHost opensca-api:/tmp/fp-samples.json 2>&1 | Out-Null

Write-Output '=== 1) 容器内训练 ==='
docker exec opensca-api python /tmp/train_fp.py 2>&1 | Select-Object -Last 2

Write-Output '=== 2) 落到检测器默认路径（宿主机侧，容器挂载可见） ==='
New-Item -ItemType Directory -Force -Path (Split-Path $modelHost -Parent) | Out-Null
docker cp opensca-api:/tmp/fp_detector.pkl $modelHost 2>&1 | Out-Null
docker cp opensca-api:/tmp/fp_detector.pkl.sha256 ($modelHost + '.sha256') 2>&1 | Out-Null
Write-Output ("宿主存在: " + (Test-Path $modelHost))
docker exec opensca-api python -c "from pathlib import Path; from opensca_scanner.core.nlp import false_positive_detector as m; print('容器内可见=' + str(Path(m.DEFAULT_MODEL_PATH).is_file()))" 2>&1 | Select-Object -Last 1

Write-Output '=== 3) 接口验证（模型就位应 degraded=False） ==='
& pwsh -NoProfile -File (Join-Path $here 'with-env.ps1') smoke_once.py 2>&1 | Select-Object -Skip 1 -First 4

Write-Output '=== 4) 撤回并复查（应回到 degraded=True + 诚实原因） ==='
Remove-Item $modelHost, ($modelHost + '.sha256') -Force -ErrorAction SilentlyContinue
docker exec opensca-api rm -f /tmp/fp_detector.pkl /tmp/fp_detector.pkl.sha256 /tmp/train_fp.py /tmp/fp-samples.json 2>&1 | Out-Null
& pwsh -NoProfile -File (Join-Path $here 'with-env.ps1') smoke_once.py 2>&1 | Select-Object -Skip 1 -First 4
Write-Output 'SMOKE2_DONE'
