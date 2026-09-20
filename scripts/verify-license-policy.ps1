# 许可证策略端到端验证（P1 ⑤）
#
# 验证的是"策略真的能改变结论"，不只是接口能返回 200：
#   未配置 → 全 REVIEW；导入模板 → 宽松许可证 ALLOW；显式配置 DENY → 命中并给出义务；
#   非法动作 / DENY 缺义务 → 400；删掉规则 → 回到模板口径。
# 凭据只从 .env 读取、只用于请求头，不打印。
$ErrorActionPreference = 'Stop'
$root = 'D:/AI编程项目/供应链/opensca'
$envMap = @{}
Get-Content "$root/.env" -Encoding UTF8 | ForEach-Object {
    if ($_ -match '^\s*([A-Za-z0-9_]+)\s*=\s*(.*)$') { $envMap[$Matches[1]] = $Matches[2].Trim().Trim('"').Trim("'") }
}
$base = 'http://127.0.0.1:8080/api'
$projectId = 30
$script:fail = 0

function Step([string]$text) { Write-Output ("`n=== " + $text + " ===") }
function Ok([string]$text) { Write-Output ("  [OK]   " + $text) }
function Bad([string]$text) { Write-Output ("  [FAIL] " + $text); $script:fail++ }

$login = Invoke-RestMethod -Method Post -Uri "$base/auth/login" -ContentType 'application/json' `
    -Body (@{ username = $envMap['OPENSCA_ADMIN_USERNAME']; password = $envMap['OPENSCA_ADMIN_PASSWORD'] } | ConvertTo-Json -Compress)
$headers = @{ Authorization = "Bearer $($login.token)" }
if (-not $login.token) { throw '登录失败，无法验证' }
Ok '管理员会话已建立'

# ── 1. 初始：未配置任何策略 → 全 REVIEW（不是放行） ──────────────
Step '1. 未配置策略时的判定（红线：不得默认放行）'
$before = Invoke-RestMethod -Uri "$base/projects/$projectId/license-policy/evaluate" -Headers $headers
Write-Output ("  组件数={0} 通过={1} 需审查={2} 拒绝={3} 未声明={4}" -f `
        $before.summary.total, $before.summary.allow, $before.summary.review, $before.summary.deny, $before.summary.undeclared)
if ($before.summary.allow -eq 0 -and $before.summary.review -eq $before.summary.total -and $before.summary.total -gt 0) {
    Ok '未配置策略时全部判为需审查（没有默认放行）'
} else {
    Bad ("未配置策略时出现了非需审查结论：allow=" + $before.summary.allow)
}
if ($before.notice -like '*尚未配置任何许可证策略*') { Ok '提示里明确写出"这不是通过"' } else { Bad ('notice 未说明未配置策略: ' + $before.notice) }

# ── 2. 导入默认模板 ─────────────────────────────────────────────
Step '2. 导入默认模板（只补缺失条目）'
$tpl = Invoke-RestMethod -Method Post -Uri "$base/license-policy/template" -Headers $headers
Write-Output ("  新增策略条数=" + $tpl.inserted)
if ($tpl.inserted -gt 0) { Ok '模板已导入' } else { Bad '模板未导入任何条目（可能已存在）' }
$tplAgain = Invoke-RestMethod -Method Post -Uri "$base/license-policy/template" -Headers $headers
if ($tplAgain.inserted -eq 0) { Ok '重复导入不覆盖已存在规则（幂等）' } else { Bad ('重复导入又插入了 ' + $tplAgain.inserted + ' 条') }
$policies = Invoke-RestMethod -Uri "$base/license-policy" -Headers $headers
Write-Output ("  策略条数=" + @($policies).Count + "，动作分布=" + (($policies | Group-Object action | ForEach-Object { "$($_.Name):$($_.Count)" }) -join ' '))
if (@($policies | Where-Object { $_.licenseId -eq '*' }).Count -eq 1) { Ok '存在兜底规则 *' } else { Bad '缺少兜底规则 *' }

# ── 3. 模板生效后：宽松许可证应为 ALLOW，且带义务 ────────────────
Step '3. 模板生效后的判定'
$after = Invoke-RestMethod -Uri "$base/projects/$projectId/license-policy/evaluate" -Headers $headers
Write-Output ("  组件数={0} 通过={1} 需审查={2} 拒绝={3} 未声明={4}" -f `
        $after.summary.total, $after.summary.allow, $after.summary.review, $after.summary.deny, $after.summary.undeclared)
$mit = $after.components | Where-Object { $_.license -eq 'MIT' } | Select-Object -First 1
if ($mit) {
    Write-Output ("  MIT 组件判定: " + $mit.name + " -> " + $mit.action + "（命中 " + $mit.matchedRule + "；义务：" + $mit.obligation + "）")
    if ($mit.action -eq 'ALLOW' -and $mit.matchedRule -eq 'MIT') { Ok 'MIT 命中 ALLOW 规则' } else { Bad 'MIT 未按策略放行' }
} else { Write-Output '  （当前项目没有 MIT 组件，跳过）' }
$reviewRow = $after.components | Where-Object { $_.action -eq 'REVIEW' } | Select-Object -First 1
if ($reviewRow) {
    Write-Output ("  需审查样例: " + $reviewRow.name + " -> " + $reviewRow.reason)
    Ok '需审查结论带可读理由'
} else { Write-Output '  （当前项目没有需审查组件）' }

# ── 4. 显式配置 DENY：必须给出义务，且要能追溯到命中规则 ─────────
Step '4. 显式配置 DENY 并观察结论变化'
$denyBody = @{ action = 'DENY'; obligation = '验证用：强制拒绝以确认命中链路'; note = '端到端验证' } | ConvertTo-Json -Compress
Invoke-RestMethod -Method Put -Uri "$base/license-policy/BSD-3-Clause" -Headers $headers -ContentType 'application/json' -Body $denyBody | Out-Null
$denied = Invoke-RestMethod -Uri "$base/projects/$projectId/license-policy/evaluate" -Headers $headers
$denyRow = $denied.components | Where-Object { $_.action -eq 'DENY' } | Select-Object -First 1
Write-Output ("  拒绝数=" + $denied.summary.deny)
if ($denyRow) {
    Write-Output ("  拒绝样例: " + $denyRow.name + " / " + $denyRow.license + "（命中 " + $denyRow.matchedRule + "；义务：" + $denyRow.obligation + "）")
    if ($denyRow.matchedRule -eq 'BSD-3-Clause' -and $denyRow.obligation) { Ok 'DENY 可追溯到命中规则与义务' }
    else { Bad 'DENY 缺少命中规则或义务（不可解释的拒绝）' }
} else { Bad '配置了 DENY 但判定结果里没有拒绝' }

# ── 5. 防御性校验：非法动作 / DENY 缺义务都要 400 ────────────────
Step '5. 防御性校验'
function ExpectBadRequest([string]$desc, [scriptblock]$call) {
    try {
        & $call | Out-Null
        Bad "$desc —— 竟然成功了（应 400）"
    } catch {
        $code = $_.Exception.Response.StatusCode.value__
        if ($code -eq 400) { Ok "$desc → 400" } else { Bad "$desc → HTTP $code（应 400）" }
    }
}
ExpectBadRequest '非法动作' {
    Invoke-RestMethod -Method Put -Uri "$base/license-policy/MIT" -Headers $headers -ContentType 'application/json' `
        -Body (@{ action = 'MAYBE' } | ConvertTo-Json -Compress)
}
ExpectBadRequest 'DENY 不填义务' {
    Invoke-RestMethod -Method Put -Uri "$base/license-policy/GPL-3.0-only" -Headers $headers -ContentType 'application/json' `
        -Body (@{ action = 'DENY' } | ConvertTo-Json -Compress)
}
ExpectBadRequest '删除不存在的策略' {
    Invoke-RestMethod -Method Delete -Uri "$base/license-policy/NOT-A-LICENSE" -Headers $headers
}

# ── 6. 附录导出 ─────────────────────────────────────────────────
Step '6. 许可证义务与结论附录'
$artDir = Join-Path $root 'artifacts\topology-evidence'
New-Item -ItemType Directory -Path $artDir -Force | Out-Null
$appendix = Join-Path $artDir ("license-obligations-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + ".html")
Invoke-WebRequest -Uri "$base/projects/$projectId/license-policy/appendix" -Headers $headers -OutFile $appendix
$html = [IO.File]::ReadAllText($appendix)
Write-Output ("  附录字节数=" + $html.Length)
foreach ($needle in @('许可证义务与结论附录', '拒绝明细', '需审查清单', '通过清单', '判定口径', '绝不默认通过', '生成人')) {
    if ($html.Contains($needle)) { Ok "附录含「$needle」" } else { Bad "附录缺「$needle」" }
}

# ── 7. 复原：删掉验证用规则，确认回到模板口径 ────────────────────
Step '7. 复原验证用规则'
Invoke-RestMethod -Method Delete -Uri "$base/license-policy/BSD-3-Clause" -Headers $headers | Out-Null
$restored = Invoke-RestMethod -Uri "$base/projects/$projectId/license-policy/evaluate" -Headers $headers
Write-Output ("  拒绝数=" + $restored.summary.deny + " 通过=" + $restored.summary.allow)
if ($restored.summary.deny -eq 0) { Ok '删除规则后判定回到模板口径（没有残留 DENY）' } else { Bad '删除规则后仍有拒绝结论' }

Write-Output ("`n=== 结果：" + $(if ($script:fail -eq 0) { '全部通过' } else { "$script:fail 项失败" }) + " ===")
if ($script:fail -gt 0) { exit 1 } else { exit 0 }
