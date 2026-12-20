import React, { useCallback, useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import TablePagination from '@mui/material/TablePagination'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import TextField from '@mui/material/TextField'
import InputAdornment from '@mui/material/InputAdornment'
import Select from '@mui/material/Select'
import MenuItem from '@mui/material/MenuItem'
import FormControl from '@mui/material/FormControl'
import InputLabel from '@mui/material/InputLabel'
import Grid from '@mui/material/Grid'
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'
import Checkbox from '@mui/material/Checkbox'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import SearchIcon from '@mui/icons-material/Search'
import { RISK_COLORS, STATUS_COLORS, formatDateTime, exportCsv, severityLabel } from '../utils'
import { bulkUpdateFindingStatus, getVexSummary, exportOpenVex, importOpenVex, getVexAppendixUrl, downloadWithAuth } from '../api/client'
import { searchFindings, fetchFindingsSummary } from '../api/findingSearch'
import { useActiveCustomer } from '../hooks/useActiveCustomer'
import EnginePanels, { findingSource } from '../components/EnginePanels'

/** 批量处理可选的目标状态：与后端 submitReview 能真正改状态的值对齐。 */
export const BATCH_STATUS_OPTIONS = [
  { value: 'CONFIRMED', label: '确认风险' },
  { value: 'FALSE_POSITIVE', label: '标记误报' },
  { value: 'WONT_FIX', label: '不修复' },
]

const statusAlias = {
  待确认: 'open',
  已确认: 'confirmed',
  整改中: 'remediating',
  已复测: 'retested',
  已关闭: 'closed',
  误报: 'false_positive',
  接受风险: 'accepted',
  待处理: 'pending',
}

/** 后端 finding.status 枚举是大写（OPEN/CONFIRMED/...）；展示与筛选选项按真实集合对齐。 */
export const STATUS_FILTER_OPTIONS = [
  { value: 'OPEN', label: '待确认' },
  { value: 'CONFIRMED', label: '已确认' },
  { value: 'RETESTING', label: '复测中' },
  { value: 'FIXED', label: '已修复' },
  { value: 'FALSE_POSITIVE', label: '误报' },
  { value: 'WONT_FIX', label: '不修复' },
]

/**
 * 服务端 /findings/search 的 severity 参数用英文码（critical/high/medium/low/info），
 * 页面筛选下拉沿用中文标签——请求前在这里做一次映射，避免后端收中文查不到。
 */
const SEVERITY_QUERY = { 极危: 'critical', 高危: 'high', 中危: 'medium', 低危: 'low', 信息: 'info' }

/** 默认每页条数；后端 /findings/search 的 pageSize 上限 200。 */
const DEFAULT_PAGE_SIZE = 20

/**
 * 严重程度统一成中文标签。
 *
 * 历史/外部写入的 finding.severity 可能是英文（critical/high/medium/low），而统计卡与
 * 筛选都是按中文标签比对的——不转换就会出现“列表里有风险、统计却全是 0”。
 *
 * @param value 原始严重程度
 * @returns 中文标签（无法识别时原样返回）
 */
export function normalizeSeverity(value) {
  const raw = value === null || value === undefined ? '' : String(value).trim()
  if (!raw) return '低危'
  return severityLabel[raw.toLowerCase()] || raw
}

/** 风险条目的展示用 CVE 编号。
 *
 * 后端 FindingDto 不直接带 cveId，漏洞编号在 rawJson.rule_id 里（trivy 写入的就是 CVE/OSV 编号）；
 * 取不到时退回数字 id，保证列表不会出现一列 "--"。
 */
export function findingCveId(finding) {
  if (!finding) return '--'
  const raw = finding.rawJson || finding.raw_json || {}
  return finding.cveId || finding.rule_id || raw.rule_id || finding.finding_id || `#${finding.id ?? '--'}`
}

function normalizeFinding(finding) {
  // FindingDto 是 camelCase（componentName/projectId/createdAt）；兼容 snake_case 历史夹具。
  // 状态枚举后端大写，统一转小写供 STATUS_COLORS 查表。
  const rawStatus = finding.status === null || finding.status === undefined ? '' : String(finding.status).trim()
  const normalizedStatus = statusAlias[rawStatus] || rawStatus.toLowerCase() || 'open'
  return {
    id: finding.id || finding.finding_id || finding.cveId,
    cveId: findingCveId(finding),
    severity: normalizeSeverity(finding.severity),
    component: finding.componentName || finding.component || finding.component_name || '--',
    project: finding.projectName || finding.project || finding.project_name
      || (finding.projectId ? `#${finding.projectId}` : '--'),
    status: normalizedStatus,
    vexStatus: finding.vexStatus || finding.vex_status || 'NOT_STARTED',
    createdAt: finding.createdAt || finding.created_at || finding.detected_at
      || finding.updatedAt || finding.updated_at || '',
  }
}

// VEX 展示词表（与后端 FindingVex 对齐；“未判定”也是一个可筛选状态，不能省）
const VEX_STATUS_LABEL = {
  NOT_STARTED: '未判定',
  NOT_AFFECTED: '不受影响',
  AFFECTED: '受影响',
  FIXED: '已修复',
  UNDER_INVESTIGATION: '调查中',
}
const VEX_STATUS_COLOR = {
  NOT_STARTED: { bg: '#f5f5f5', text: '#8c8c8c' },
  NOT_AFFECTED: { bg: '#f6ffed', text: '#52C41A' },
  AFFECTED: { bg: '#fff1f0', text: '#CF1322' },
  FIXED: { bg: '#e6f7ff', text: 'var(--os-accent)' },
  UNDER_INVESTIGATION: { bg: '#fff7e6', text: '#FA8C16' },
}

export default function RiskCenter() {
  const navigate = useNavigate()
  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [vexFilter, setVexFilter] = useState('')
  // 引擎筛选：null = 不筛。两个来源：URL 上的 ?source=（工具页“看本引擎检出”深链进来），
  // 以及下方 EnginePanels 面板点击
  const [searchParams] = useSearchParams()
  const [engineFilter, setEngineFilter] = useState(() => searchParams.get('source') || null)
  const [vexSummary, setVexSummary] = useState(null)
  const [vexNotice, setVexNotice] = useState('')
  const [findings, setFindings] = useState([])
  // 服务端分页：page 从 1 开始（后端 /findings/search 1-based），过滤后回到第 1 页
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE)
  const [total, setTotal] = useState(0)
  // 统计卡数据来自 GET /findings/summary（severity 桶只含未关闭条目）
  const [summary, setSummary] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState([])
  const [batchOpen, setBatchOpen] = useState(false)
  const [batchForm, setBatchForm] = useState({ status: 'CONFIRMED', comment: '' })
  const [submitting, setSubmitting] = useState(false)
  const [batchError, setBatchError] = useState('')
  const [notice, setNotice] = useState('')

  const customerId = useActiveCustomer()

  /**
   * 主列表：切到服务端分页 /findings/search。
   *
   * keyword / severity / status 交给服务端过滤（分页与 total 同口径）；
   * 引擎来源与 VEX 是 /findings/search 没有的参数，仍对当前页数据做客户端过滤。
   */
  const loadFindings = useCallback(async () => {
    setLoading(true)
    try {
      const data = await searchFindings({
        page,
        pageSize,
        customerId,
        severity: SEVERITY_QUERY[severityFilter] || '',
        status: statusFilter,
        keyword: search.trim(),
      })
      setFindings((data.items || []).map(normalizeFinding))
      setTotal(Number(data.total) || 0)
      setError('')
    } catch (err) {
      setError(err.message || '风险数据加载失败')
    } finally {
      setLoading(false)
    }
  }, [page, pageSize, customerId, severityFilter, statusFilter, search])

  useEffect(() => { loadFindings() }, [loadFindings])

  /** 筛选变化：写入新值并回到第 1 页（同一事件内批量更新，只会触发一次请求）。 */
  const applyFilter = (setter) => (value) => {
    setter(value)
    setPage(1)
  }

  /**
   * 统计卡：GET /findings/summary。
   *
   * 失败时各卡显示 -- 而不是 0——拿不到统计不能伪装成"没有风险"。
   */
  const loadSummary = useCallback(async () => {
    try {
      setSummary(await fetchFindingsSummary({ customerId }))
    } catch {
      setSummary(null)
    }
  }, [customerId])

  useEffect(() => { loadSummary() }, [loadSummary])

  /**
   * 拉取 VEX 双口径统计（含豁免 / 不含豁免）。
   *
   * 失败不影响列表：页面主体是风险本身，统计只是口径提示；
   * 但绝不在拿不到统计时自己“算出”一个降噪后的数字——那就是掩盖风险。
   */
  const loadVexSummary = useCallback(async () => {
    try {
      setVexSummary(await getVexSummary())
    } catch {
      setVexSummary(null)
    }
  }, [])

  useEffect(() => { loadVexSummary() }, [loadVexSummary])

  /**
   * 导出 OpenVEX（当前租户范围内已做 VEX 判定的条目）。
   *
   * 前端落盘而不是后端直出：导出内容与页面口径一致（同一接口），也不需要为下载再开一个带令牌的 URL。
   */
  const handleExportOpenVex = async () => {
    setVexNotice('')
    try {
      const doc = await exportOpenVex()
      const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `openvex-${new Date().toISOString().slice(0, 10)}.json`
      a.click()
      URL.revokeObjectURL(url)
      setVexNotice(`已导出 VEX 声明 ${Array.isArray(doc?.statements) ? doc.statements.length : 0} 条`)
    } catch (err) {
      setVexNotice(err.message || '导出 OpenVEX 失败')
    }
  }

  /**
   * 生成并下载 VEX 附录（含双口径 + 逐条声明）。
   *
   * 说明：主报告由扫描服务在扫描时生成，VEX 是扫描之后判定的，所以附录是平台侧独立产物；
   * 交付时两者一起发，口径以附录里的两套数字为准。
   */
  const handleExportAppendix = async () => {
    setVexNotice('')
    try {
      await downloadWithAuth(getVexAppendixUrl(), 'vex-appendix.html')
      setVexNotice('VEX 附录已生成并开始下载（含双口径与逐条声明）')
    } catch (err) {
      setVexNotice(err.message || '生成 VEX 附录失败')
    }
  }

  /** 导入 OpenVEX（仅管理员）：逐条容错，结果如实回显命中/未匹配/错误数。 */
  const handleImportOpenVex = async (event) => {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    setVexNotice('导入中…')
    try {
      const text = await file.text()
      const result = await importOpenVex(JSON.parse(text))
      await loadFindings()
      await loadVexSummary()
      setVexNotice(
        `导入完成：命中 ${result.matched} 条、更新 ${result.updated} 条、`
          + `未匹配 ${(result.unmatched || []).length} 条、错误 ${(result.errors || []).length} 条`,
      )
    } catch (err) {
      setVexNotice(err.message || '导入 OpenVEX 失败')
    }
  }

  // 关键词 / 严重程度 / 状态已由服务端过滤（/findings/search）；
  // 这里只对"服务端没有对应参数"的维度做当前页内的客户端过滤。
  const filtered = findings.filter(f => {
    // 引擎维度筛选：来源取自 rawJson.extra_data.source（与扫描服务侧同一口径）
    if (engineFilter && findingSource(f) !== engineFilter) return false
    if (vexFilter && f.vexStatus !== vexFilter) return false
    return true
  })

  const onlySelectedOnPage = filtered.length > 0 && filtered.every(f => selected.includes(f.id))

  const toggleOne = (id) => {
    setSelected(prev => (prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id]))
  }

  const toggleAll = () => {
    setSelected(onlySelectedOnPage ? [] : filtered.map(f => f.id))
  }

  const handleExport = () => {
    const headers = ['CVE ID', '严重程度', '组件', '项目', '状态', '发现时间']
    const rows = filtered.map(f => [
      f.cveId, f.severity, f.component, f.project,
      (STATUS_COLORS[f.status] || {}).label || f.status,
      formatDateTime(f.createdAt),
    ])
    exportCsv(`opensca-risks-${new Date().toISOString().slice(0, 10)}.csv`, headers, rows)
  }

  const handleBatch = async () => {
    if (!selected.length) return
    setSubmitting(true)
    setBatchError('')
    try {
      await bulkUpdateFindingStatus(selected, batchForm.status, batchForm.comment.trim())
      setBatchOpen(false)
      setNotice(`已处理 ${selected.length} 条风险`)
      setSelected([])
      setBatchForm({ status: 'CONFIRMED', comment: '' })
      await loadFindings()
    } catch (err) {
      setBatchError(err.message || '批量处理失败，请稍后重试')
    } finally {
      setSubmitting(false)
    }
  }

  /** 统计卡：来自 /findings/summary 的未关闭口径；拿不到时显示 -- 而不是 0。 */
  const summaryBySeverity = summary?.bySeverity || {}
  const statValue = (value) => (summary === null ? '--' : String(value ?? 0))
  const stats = [
    { key: 'critical', label: '极危', value: statValue(summaryBySeverity.critical), color: RISK_COLORS.critical.text },
    { key: 'high', label: '高危', value: statValue(summaryBySeverity.high), color: RISK_COLORS.high.text },
    { key: 'medium', label: '中危', value: statValue(summaryBySeverity.medium), color: RISK_COLORS.medium.text },
    { key: 'low', label: '低危', value: statValue(summaryBySeverity.low), color: RISK_COLORS.low.text },
    { key: 'info', label: '信息', value: statValue(summaryBySeverity.info), color: RISK_COLORS.info.text },
    { key: 'open', label: '未关闭', value: statValue(summary?.open), color: RISK_COLORS.none.text },
  ]

  return (
    <Box>
      <Typography variant="h4" sx={{ fontWeight: 600, mb: 2.5 }}>风险中心</Typography>
      {notice && <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>}
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        {stats.map((s, i) => (
          <Grid item xs={6} sm={3} key={i}>
            <Card sx={{ borderRadius: 2, borderLeft: `4px solid ${s.color}` }}>
              <CardContent sx={{ py: 1.5, px: 2 }}>
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>{s.label}</Typography>
                <Typography variant="h4" sx={{ fontWeight: 700, color: s.color }} data-testid={`stat-${s.key}`}>{s.value}</Typography>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>
      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent sx={{ py: 1.5, '&:last-child': { pb: 1.5 }, px: 2.5 }}>
          <Grid container spacing={2} alignItems="center">
            <Grid item xs={12} sm={3}>
              <TextField fullWidth size="small" placeholder="搜索 CVE ID / 组件名..." value={search} onChange={(e) => setSearch(e.target.value)}
                InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ fontSize: 18, color: '#8c8c8c' }} /></InputAdornment> }} />
            </Grid>
            <Grid item xs={6} sm={2}>
              <FormControl fullWidth size="small">
                <InputLabel id="risk-severity-label">严重程度</InputLabel>
                <Select labelId="risk-severity-label" id="risk-severity" value={severityFilter} label="严重程度" onChange={(e) => applyFilter(setSeverityFilter)(e.target.value)}>
                  <MenuItem value="">全部</MenuItem>
                  {['极危', '高危', '中危', '低危'].map(s => <MenuItem key={s} value={s}>{s}</MenuItem>)}
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={6} sm={2}>
              <FormControl fullWidth size="small">
                <InputLabel id="risk-status-label">状态</InputLabel>
                <Select labelId="risk-status-label" id="risk-status" value={statusFilter} label="状态" onChange={(e) => applyFilter(setStatusFilter)(e.target.value)}>
                  <MenuItem value="">全部</MenuItem>
                  {STATUS_FILTER_OPTIONS.map((o) => <MenuItem key={o.value} value={o.value}>{o.label}</MenuItem>)}
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={6} sm={2}>
              <FormControl fullWidth size="small">
                <InputLabel id="risk-vex-label">VEX</InputLabel>
                <Select labelId="risk-vex-label" id="risk-vex" value={vexFilter} label="VEX" onChange={(e) => setVexFilter(e.target.value)}>
                  <MenuItem value="">全部</MenuItem>
                  {Object.entries(VEX_STATUS_LABEL).map(([k, v]) => <MenuItem key={k} value={k}>{v}</MenuItem>)}
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={12} sm={3}>
              <Box sx={{ display: 'flex', gap: 1 }}>
                <Button
                  variant="contained"
                  size="small"
                  aria-label="risk-batch-open"
                  disabled={!selected.length}
                  onClick={() => { setBatchError(''); setBatchOpen(true) }}
                  sx={{ textTransform: 'none', borderRadius: 6 }}
                >
                  批量处理{selected.length ? `（${selected.length}）` : ''}
                </Button>
                <Button variant="outlined" size="small" aria-label="risk-export" onClick={handleExport} sx={{ textTransform: 'none', borderRadius: 6 }}>导出</Button>
              </Box>
            </Grid>
          </Grid>
          {/* 双口径：含豁免与不含豁免必须同时给出，禁止只显示降噪后的数字 */}
          <Typography variant="caption" sx={{ color: 'text.secondary', mt: 1.5, display: 'block' }} aria-label="vex-summary">
            {vexSummary
              ? `VEX 双口径：有效风险 ${vexSummary.effective} 条（其中已声明不受影响 ${vexSummary.exempted} 条，含豁免合计 ${vexSummary.total} 条）`
              : 'VEX 双口径：统计暂不可用（列表不受影响）'}
          </Typography>
          {/* VEX 交付物：导出/导入声明（OpenVEX）、生成附录（含双口径） */}
          <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', mt: 1.5, flexWrap: 'wrap' }}>
            <Button size="small" variant="outlined" aria-label="vex-export" onClick={handleExportOpenVex} sx={{ textTransform: 'none', borderRadius: 6 }}>导出 OpenVEX</Button>
            <Button size="small" variant="outlined" aria-label="vex-appendix" onClick={handleExportAppendix} sx={{ textTransform: 'none', borderRadius: 6 }}>生成 VEX 附录</Button>
            <Button size="small" variant="outlined" component="label" aria-label="vex-import" sx={{ textTransform: 'none', borderRadius: 6 }}>
              导入 OpenVEX
              <input type="file" accept=".json,application/json" hidden onChange={handleImportOpenVex} />
            </Button>
            {vexNotice && <Typography variant="caption" sx={{ color: 'text.secondary' }} aria-label="vex-notice">{vexNotice}</Typography>}
          </Box>
        </CardContent>
      </Card>
      {/* 按引擎分块：每个检测组件一块，点一下按该引擎筛选（0 条也是一种信息：未开启或未命中） */}
      <EnginePanels
        findings={findings}
        activeSource={engineFilter}
        onSelectSource={setEngineFilter}
      />

      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell padding="checkbox">
                  <Checkbox
                    size="small"
                    inputProps={{ 'aria-label': 'risk-select-all' }}
                    checked={onlySelectedOnPage}
                    indeterminate={!onlySelectedOnPage && selected.length > 0}
                    onChange={toggleAll}
                  />
                </TableCell>
                <TableCell>CVE ID</TableCell>
                <TableCell>严重程度</TableCell>
                <TableCell>组件</TableCell>
                <TableCell>项目</TableCell>
                <TableCell>状态</TableCell>
                <TableCell>VEX</TableCell>
                <TableCell>发现时间</TableCell>
                <TableCell align="center">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {loading && (
                <TableRow>
                  <TableCell colSpan={9} align="center" sx={{ py: 4 }}>
                    <CircularProgress size={24} />
                  </TableCell>
                </TableRow>
              )}
              {!loading && error && (
                <TableRow>
                  <TableCell colSpan={9}>
                    <Alert severity="error">{error}</Alert>
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={9} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                    暂无风险数据
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.map((f) => {
                const rc = RISK_COLORS[severityLabelRev[f.severity]] || {}
                const sc = STATUS_COLORS[f.status] || {}
                return (
                  <TableRow key={f.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/risks/${f.id}`)}>
                    <TableCell padding="checkbox">
                      <Checkbox
                        size="small"
                        inputProps={{ 'aria-label': `risk-select-${f.id}` }}
                        checked={selected.includes(f.id)}
                        onClick={(e) => e.stopPropagation()}
                        onChange={() => toggleOne(f.id)}
                      />
                    </TableCell>
                    <TableCell><Typography variant="body2" sx={{ fontWeight: 500, color: 'var(--os-accent)', fontSize: 12 }}>{f.cveId}</Typography></TableCell>
                    <TableCell><Chip label={f.severity} size="small" sx={{ bgcolor: rc.bg, color: rc.text, fontSize: 11, fontWeight: 600 }} /></TableCell>
                    <TableCell>{f.component}</TableCell>
                    <TableCell>{f.project}</TableCell>
                    <TableCell><Chip label={sc.label || f.status} size="small" sx={{ bgcolor: sc.bg, color: sc.text, fontSize: 11 }} /></TableCell>
                    <TableCell>
                      <Chip
                        label={VEX_STATUS_LABEL[f.vexStatus] || f.vexStatus}
                        size="small"
                        sx={{ bgcolor: (VEX_STATUS_COLOR[f.vexStatus] || {}).bg, color: (VEX_STATUS_COLOR[f.vexStatus] || {}).text, fontSize: 11 }}
                      />
                    </TableCell>
                    <TableCell><Typography variant="caption">{formatDateTime(f.createdAt)}</Typography></TableCell>
                    <TableCell align="center">
                      <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                        onClick={(e) => { e.stopPropagation(); navigate(`/risks/${f.id}`) }}>
                        详情
                      </Button>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </TableContainer>
        {/* 服务端分页：page 1-based 由这里做 0-based 转换；pageSize 上限与后端 clamp 对齐 */}
        <TablePagination
          component="div"
          count={total}
          page={page - 1}
          rowsPerPage={pageSize}
          rowsPerPageOptions={[10, 20, 50, 100, 200]}
          onPageChange={(event, newPage) => setPage(newPage + 1)}
          onRowsPerPageChange={(event) => {
            setPageSize(Number(event.target.value) || DEFAULT_PAGE_SIZE)
            setPage(1)
          }}
          getItemAriaLabel={(type) => (type === 'next' ? '下一页' : '上一页')}
          labelDisplayedRows={({ from, to, count }) => `第 ${from}-${to} 条 / 共 ${count} 条`}
          labelRowsPerPage="每页条数"
        />
      </Card>

      {/* 批量处理：选中的风险按同一状态逐条提交复核，服务端逐条校验租户归属 */}
      <Dialog open={batchOpen} onClose={() => !submitting && setBatchOpen(false)} maxWidth="xs" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>批量处理 {selected.length} 条风险</DialogTitle>
        <DialogContent>
          {batchError && <Alert severity="error" sx={{ mb: 2 }}>{batchError}</Alert>}
          <FormControl fullWidth size="small" sx={{ mt: 1, mb: 2 }}>
            <InputLabel>目标状态</InputLabel>
            <Select label="目标状态" value={batchForm.status} onChange={(e) => setBatchForm({ ...batchForm, status: e.target.value })}>
              {BATCH_STATUS_OPTIONS.map(o => <MenuItem key={o.value} value={o.value}>{o.label}</MenuItem>)}
            </Select>
          </FormControl>
          <TextField
            fullWidth multiline minRows={2} maxRows={4} size="small" label="备注（可选）"
            value={batchForm.comment}
            onChange={(e) => setBatchForm({ ...batchForm, comment: e.target.value })}
          />
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setBatchOpen(false)} disabled={submitting} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            variant="contained"
            aria-label="risk-batch-submit"
            onClick={handleBatch}
            disabled={submitting || !selected.length}
            sx={{ textTransform: 'none', borderRadius: 2 }}
          >
            {submitting ? '处理中…' : '确认处理'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}

const severityLabelRev = { '极危': 'critical', '高危': 'high', '中危': 'medium', '低危': 'low' }