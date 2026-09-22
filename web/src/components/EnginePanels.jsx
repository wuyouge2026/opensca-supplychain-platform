import React, { useMemo } from 'react'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import { RISK_COLORS } from '../utils'

/**
 * 检测组件（引擎）清单：与后端 `ScanController` 的开关一一对应。
 *
 * 为什么要显式列出来（而不是只统计出现过的来源）：**"开了但 0 条"与"没开"必须分得清**。
 * 只展示出现过的来源，会把"这个引擎没打开"误读成"平台不支持"；列全之后 0 条也是一种信息。
 *
 * 这里的 source 必须与各引擎写进 finding.extra_data.source 的串**逐字一致**：
 * 写不一致时（如 code_clone vs code-clone、fuzzing-builtin vs fuzzing），该面板会显示
 * 0 条，而结果里会多出一个"裸块"（标签就是原始 key）——差异清单见 constants/toolInventory.js。
 */
export const ENGINE_SOURCES = [
  { source: 'osv-scanner', label: 'OSV 漏洞库' },
  { source: 'trivy', label: 'Trivy（依赖/容器）' },
  { source: 'semgrep', label: 'Semgrep（代码）' },
  { source: 'secret-builtin', label: '密钥/凭据泄露' },
  { source: 'depreach', label: '可达性分析 depeReach' },
  { source: 'jelly', label: 'Jelly 静态分析' },
  { source: 'guarddog', label: 'GuardDog 恶意包检测' },
  { source: 'ai_malicious', label: 'AI 恶意包判定' },
  { source: 'provenance', label: '来源证明 SLSA/in-toto' },
  { source: 'code-clone', label: '代码克隆检测' },
  { source: 'container', label: '容器配置检查' },
  { source: 'cicd', label: 'CI/CD 检查' },
  { source: 'lifecycle', label: '组件生命周期 EOL' },
  { source: 'activity', label: '维护活跃度' },
  { source: 'iast', label: 'IAST 运行时' },
  { source: 'fuzzing', label: '模糊测试' },
  { source: 'dast', label: 'DAST 动态扫描' },
  { source: 'nuclei', label: 'DAST · Nuclei' },
  { source: 'zap', label: 'DAST · OWASP ZAP' },
]

/** 严重级别归一到四个桶（历史数据可能是英文、也可能带中文标签）。 */
export function severityKey(value) {
  const text = String(value ?? '').trim().toLowerCase()
  if (text.includes('critical') || text.includes('严重')) return 'critical'
  if (text.includes('high') || text.includes('高')) return 'high'
  if (text.includes('medium') || text.includes('中')) return 'medium'
  if (text.includes('low') || text.includes('低')) return 'low'
  return 'unknown'
}

/**
 * 取一条发现的引擎来源。
 *
 * 与后端 `finding.rawJson.extra_data.source` 一致；多引擎命中会是 `osv-scanner+trivy`
 * 这种形式，取第一个作为主来源（与扫描服务侧 `scan_engine.py` 的拆分口径相同）。
 *
 * @param finding 发现记录（后端 FindingDto）
 * @returns 引擎来源标识（取不到时返回 '未知'）
 */
export function findingSource(finding) {
  const raw = finding?.rawJson || finding?.raw_json || {}
  const extra = raw.extra_data || {}
  const source = String(extra.source || extra.scanner || '').trim()
  if (source) return source.split('+')[0].trim()
  const ruleId = String(raw.rule_id || '')
  const prefix = ruleId.split(/[-_:]/)[0]
  return prefix ? prefix.toLowerCase() : '未知'
}

/**
 * 按引擎分组。
 *
 * @param findings 发现列表
 * @param sources 引擎清单（默认全部；测试可传子集）
 * @returns 每项 `{source, label, count, bySeverity}`；清单内 0 条的也会返回
 */
export function groupByEngine(findings, sources = ENGINE_SOURCES) {
  const buckets = new Map(
    sources.map((item) => [item.source, { ...item, count: 0, bySeverity: {} }]),
  )
  for (const finding of findings || []) {
    const key = findingSource(finding)
    if (!buckets.has(key)) {
      buckets.set(key, { source: key, label: key, count: 0, bySeverity: {} })
    }
    const bucket = buckets.get(key)
    bucket.count += 1
    const sev = severityKey(finding?.severity)
    bucket.bySeverity[sev] = (bucket.bySeverity[sev] || 0) + 1
  }
  return [...buckets.values()].sort((left, right) => right.count - left.count)
}

/**
 * 引擎分块面板：每个检测组件一块，显示检出数与该块的严重度分布；点击可按该引擎筛选列表。
 *
 * @param findings 当前已加载的发现列表
 * @param activeSource 当前筛选的引擎（高亮）
 * @param onSelectSource 点击回调（传 null 表示取消筛选）
 */
export default function EnginePanels({ findings, activeSource = null, onSelectSource }) {
  const panels = useMemo(() => groupByEngine(findings), [findings])
  const withHits = panels.filter((panel) => panel.count > 0)

  return (
    <Box sx={{ mb: 2 }}>
      <Box sx={{ display: 'flex', alignItems: 'baseline', gap: 1, mb: 1 }}>
        <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
          检测组件
        </Typography>
        <Typography variant="body2" color="text.secondary">
          {withHits.length} 个有发现 · {panels.length - withHits.length} 个 0 条
          （0 条 = 该引擎本次未开启或未命中）
        </Typography>
        {activeSource ? (
          <Chip
            size="small"
            label={`已筛选：${activeSource} ✕`}
            color="primary"
            onClick={() => onSelectSource && onSelectSource(null)}
          />
        ) : null}
      </Box>

      {withHits.length === 0 ? (
        <Alert severity="info" sx={{ mb: 1 }}>
          当前列表里没有按引擎归因的发现——若刚做过扫描，请确认相应引擎已在新建扫描时打开。
        </Alert>
      ) : null}

      <Grid container spacing={1.5}>
        {panels.map((panel) => {
          const active = activeSource === panel.source
          return (
            <Grid item xs={12} sm={6} md={4} lg={3} key={panel.source}>
              <Tooltip title={panel.count > 0 ? '点击按该引擎筛选列表' : '本次未命中'}>
                <Card
                  variant="outlined"
                  onClick={() => onSelectSource && onSelectSource(active ? null : panel.source)}
                  sx={{
                    cursor: 'pointer',
                    borderRadius: 2,
                    borderColor: active ? 'primary.main' : 'divider',
                    bgcolor: active ? 'action.selected' : 'background.paper',
                    opacity: panel.count > 0 ? 1 : 0.65,
                  }}
                >
                  <CardContent sx={{ py: 1.5, '&:last-child': { pb: 1.5 } }}>
                    <Typography variant="body2" noWrap title={panel.label}>
                      {panel.label}
                    </Typography>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mt: 0.5 }}>
                      <Typography variant="h6" sx={{ fontWeight: 700 }}>
                        {panel.count}
                      </Typography>
                      {['critical', 'high', 'medium', 'low'].map((sev) =>
                        panel.bySeverity[sev] ? (
                          <Chip
                            key={sev}
                            size="small"
                            label={`${sev[0].toUpperCase()}${panel.bySeverity[sev]}`}
                            sx={{
                              height: 20,
                              bgcolor: RISK_COLORS?.[sev] || '#9e9e9e',
                              color: '#fff',
                              fontSize: 11,
                            }}
                          />
                        ) : null,
                      )}
                    </Box>
                  </CardContent>
                </Card>
              </Tooltip>
            </Grid>
          )
        })}
      </Grid>
    </Box>
  )
}