import React, { useState, useMemo, useEffect } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import Divider from '@mui/material/Divider'
import Tabs from '@mui/material/Tabs'
import Tab from '@mui/material/Tab'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Paper from '@mui/material/Paper'
import CircularProgress from '@mui/material/CircularProgress'
import Alert from '@mui/material/Alert'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import TextField from '@mui/material/TextField'
import MenuItem from '@mui/material/MenuItem'
import Timeline from '@mui/lab/Timeline'
import TimelineItem from '@mui/lab/TimelineItem'
import TimelineSeparator from '@mui/lab/TimelineSeparator'
import TimelineConnector from '@mui/lab/TimelineConnector'
import TimelineContent from '@mui/lab/TimelineContent'
import TimelineDot from '@mui/lab/TimelineDot'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import AutoFixHighIcon from '@mui/icons-material/AutoFixHigh'
import DownloadIcon from '@mui/icons-material/Download'
import RateReviewIcon from '@mui/icons-material/RateReview'
import ReplayIcon from '@mui/icons-material/Replay'
import AiSuggestionBadge from '../components/AiSuggestionBadge'
// 误报判定是"是不是误报"，修复建议草稿是"该怎么修"：两个能力分开调用
import { createRemediationDraft, getRemediationStatus, updateFindingVex } from '../api/client'
import { RISK_COLORS, formatDateTime } from '../utils'
import request from '../sdk/request'

const severityMap = { critical: '极危', high: '高危', medium: '中危', low: '低危', info: '信息' }
const severityColor = { critical: '#FF3333', high: '#FF8000', medium: '#2D6BE6', low: '#339900', info: '#999999' }

// VEX 词表：与后端 FindingVex / OpenVEX 对齐，前端不自行发明取值
const VEX_STATUS_OPTIONS = [
  { value: 'NOT_STARTED', label: '未判定' },
  { value: 'NOT_AFFECTED', label: '不受影响（依据 VEX 豁免）' },
  { value: 'AFFECTED', label: '受影响（待修复）' },
  { value: 'FIXED', label: '已修复' },
  { value: 'UNDER_INVESTIGATION', label: '调查中' },
]
const VEX_JUSTIFICATION_OPTIONS = [
  { value: 'COMPONENT_NOT_PRESENT', label: '组件不存在' },
  { value: 'VULNERABLE_CODE_NOT_PRESENT', label: '不含受影响代码' },
  { value: 'VULNERABLE_CODE_NOT_IN_EXECUTE_PATH', label: '受影响代码不在执行路径' },
  { value: 'VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY', label: '攻击者无法控制该代码' },
  { value: 'INLINE_MITIGATIONS_ALREADY_EXIST', label: '已有内联缓解措施' },
]

const mockFinding = {
  id: 'CVE-2024-1234', title: 'Apache Log4j 远程代码执行漏洞', severity: 'critical', cvss: 9.8,
  component: 'log4j-core', version: '2.14.1', project: 'spring-boot-app', status: 'remediating',
  description: 'Apache Log4j 存在远程代码执行漏洞，攻击者可利用 JNDI 注入执行任意代码。',
  recommendation: '升级到 Log4j 2.17.0 或更高版本',
  affectedVersion: '<=2.14.1', fixedVersion: '2.17.0',
  timeline: [
    { action: '发现', user: 'OpenSCA扫描', timestamp: '2026-06-10T10:00:00' },
    { action: '确认', user: '张三', timestamp: '2026-06-10T14:30:00' },
    { action: '整改中', user: '李四', timestamp: '2026-06-11T09:00:00' },
    { action: '复测', user: '', timestamp: '' },
  ],
}

const mockImpactRecords = [
  { project: 'spring-boot-app', component: 'log4j-core', version: '2.14.1', severity: 'critical', path: 'spring-boot-app > log4j-core@2.14.1', fixVersion: '2.17.0' },
  { project: 'react-frontend', component: 'log4j-api', version: '2.14.1', severity: 'high', path: 'react-frontend > log4j-api@2.14.1', fixVersion: '2.17.0' },
  { project: 'node-api-service', component: 'log4j-core', version: '2.14.0', severity: 'critical', path: 'node-api-service > log4j-core@2.14.0', fixVersion: '2.17.0' },
  { project: 'python-ml-pipeline', component: 'log4j-slf4j', version: '2.14.1', severity: 'medium', path: 'python-ml-pipeline > log4j-slf4j@2.14.1', fixVersion: '2.17.0' },
]

const mockSummary = {
  affectedProjects: 4,
  affectedComponents: 3,
  maxSeverity: 'critical',
}

export default function RiskDetail() {
  const { riskId } = useParams()
  const navigate = useNavigate()
  const [tabValue, setTabValue] = useState(0)
  const [finding, setFinding] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [reviewOpen, setReviewOpen] = useState(false)
  const [reviewStatus, setReviewStatus] = useState('CONFIRMED')
  const [reviewComment, setReviewComment] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [remediation, setRemediation] = useState({ checked: false, available: false })
  const [generatingDraft, setGeneratingDraft] = useState(false)
  const [draftNotice, setDraftNotice] = useState('')
  const [vexStatus, setVexStatus] = useState('NOT_STARTED')
  const [vexJustification, setVexJustification] = useState('')
  const [vexSaving, setVexSaving] = useState(false)
  const [vexNotice, setVexNotice] = useState(null)
  // 仅管理员可改 VEX（服务端同样只放 ADMIN；前端不给误导性的可点控件）
  const isAdmin = useMemo(() => {
    try {
      return JSON.parse(localStorage.getItem('user') || 'null')?.role === 'ADMIN'
    } catch {
      return false
    }
  }, [])

  useEffect(() => {
    let mounted = true
    setLoading(true)
    request.get('/findings/' + riskId)
      .then(res => {
        if (!mounted) return
        setFinding(res.data)
        // 服务端是事实源：VEX 取值以返回值为准，不在前端猜默认
        setVexStatus(res.data?.vexStatus || 'NOT_STARTED')
        setVexJustification(res.data?.vexJustification || '')
      })
      .catch(err => { if (mounted) setError(err.message || '加载风险详情失败') })
      .finally(() => { if (mounted) setLoading(false) })
    return () => { mounted = false }
  }, [riskId])

  // 修复建议草稿是否可用（总开关 + 大模型是否已配置）：不可用时按钮置灰并说明原因
  useEffect(() => {
    let mounted = true
    getRemediationStatus()
      .then((data) => { if (mounted) setRemediation({ ...data, checked: true }) })
      .catch(() => { if (mounted) setRemediation({ checked: true, available: false }) })
    return () => { mounted = false }
  }, [])

  /**
   * 提交复核。status 可由调用方显式给出（卡片上的「确认漏洞 / 标记误报」快捷按钮），
   * 缺省时取弹窗里选的状态——两条入口共用同一份请求逻辑，避免再出现
   * “快捷按钮调了个不存在的函数”那种事故。
   *
   * 为什么只认字符串：本函数同时挂在 `onClick={handleReview}`（弹窗按钮）这种裸绑定上，
   * React 会把 SyntheticEvent 当作第一个实参传进来；事件对象里挂着 DOM 节点和 React
   * fiber（互相引用），一旦被塞进请求体，`JSON.stringify` 会抛
   * “Converting circular structure to JSON ... __reactFiber ... closes the circle”，
   * 用户看到的就是一句天书。这里显式做类型收口，任何非字符串一律回落到下拉框的选择值。
   */
  const handleReview = async (status) => {
    const nextStatus = typeof status === 'string' && status ? status : reviewStatus
    setSubmitting(true)
    try {
      const res = await request.post('/findings/' + riskId + '/review', {
        reviewer: localStorage.getItem('user') ? JSON.parse(localStorage.getItem('user')).username || '' : '',
        status: nextStatus,
        comment: typeof reviewComment === 'string' ? reviewComment : '',
      })
      setFinding(res.data)
      setReviewOpen(false)
      setReviewComment('')
    } catch (err) {
      alert('复核提交失败: ' + (err.message || ''))
    } finally {
      setSubmitting(false)
    }
  }

  const handleRetest = async () => {
    if (!window.confirm('确定发起复测？')) return
    try {
      const res = await request.post('/findings/' + riskId + '/retest', {
        scanTaskId: null,
        comment: '手动触发复测',
      })
      setFinding(res.data)
    } catch (err) {
      alert('复测发起失败: ' + (err.message || ''))
    }
  }

  /**
   * 保存 VEX 判定。
   *
   * 为什么理由只在 NOT_AFFECTED 时提交：服务端对「非豁免状态带理由」返回 400，
   * 前端跟着置空可以少一次无意义的报错往返。
   */
  const handleSaveVex = async () => {
    setVexSaving(true)
    setVexNotice(null)
    try {
      const res = await updateFindingVex(
        riskId,
        vexStatus,
        vexStatus === 'NOT_AFFECTED' ? vexJustification : '',
      )
      setFinding(res.data)
      setVexStatus(res.data?.vexStatus || vexStatus)
      setVexJustification(res.data?.vexJustification || '')
      setVexNotice({ ok: true, text: 'VEX 判定已保存（已写入审计）' })
    } catch (err) {
      setVexNotice({ ok: false, text: err.message || 'VEX 判定保存失败' })
    } finally {
      setVexSaving(false)
    }
  }

  if (loading) return <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}><CircularProgress /></Box>
  if (error) return <Box sx={{ p: 3 }}><Alert severity="error">{error}</Alert></Box>
  if (!finding) return null

  const f = finding
  const sevLabel = severityMap[f.severity] || f.severity
  const rc = RISK_COLORS[f.severity] || {}
  const raw = f.rawJson || {}
  // R-15：KEV/EPSS 优先级标注（来自评分器 threat_intel，随 raw_json.extra_data 落库）
  const extra = raw.extra_data || raw.extraData || {}
  const isKev = Boolean(extra.kev)
  const epssValue = typeof extra.epss === 'number' ? extra.epss : null
  // Q-03（扫描 #90）：critical BLOCK 的 6 条全部来自 AI 恶意包检测，
  // 判定证据（置信度/模型）此前只在 JSON 报告里，人工复核无入口。
  // 这里把 extra_data 的 ai_malicious_prob / ai_benign_prob / model_path 暴露成芯片。
  const aiProb = typeof extra.ai_malicious_prob === 'number' ? extra.ai_malicious_prob : null
  const aiBenignProb = typeof extra.ai_benign_prob === 'number' ? extra.ai_benign_prob : null
  const aiModelPath = extra.model_path || ''
  const showAiEvidence = aiProb !== null

  // 草稿可用性说明（按钮 title）：只在服务端已确认状态后才给原因，避免误报
  const draftDisabledReason = !remediation.checked
    ? ''
    : !remediation.enabled
      ? '该功能已关闭（OPENSCA_REMEDIATION_ENABLED=false）'
      : !remediation.llmAvailable
        ? '大模型未启用或未配置，请先到「AI 大模型配置」启用'
        : ''

  const handleGenerateDraft = async () => {
    setDraftNotice('')
    setGeneratingDraft(true)
    try {
      const created = await createRemediationDraft(f.id)
      // 草稿只在草稿域：跳到草稿箱查看与审核（不会改变本风险的任何状态）
      navigate(`/remediation-drafts?draft=${created.id}`)
    } catch (err) {
      setDraftNotice(err.message || '生成修复建议草稿失败')
    } finally {
      setGeneratingDraft(false)
    }
  }

  const handleExportCsv = () => {
    const headers = ['组件名称', '组件版本', '严重性', '状态']
    const rows = [[f.componentName, f.componentVersion, f.severity, f.status]]
    const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n')
    const blob = new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8;' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `impact_${f.id}.csv`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/risks')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>
        返回风险列表
      </Button>
      <Grid container spacing={2.5}>
        <Grid item xs={12} md={8}>
          {/* 基本信息卡片 */}
          <Card sx={{ borderRadius: 2, mb: 2.5 }}>
            <CardContent>
              {/* minWidth:0 + flexShrink:0：OSV 那种整句长标题会把右侧按钮挤成折行小方块
                  （实测被压到 64×54、文字折成两行，看上去就像按钮没显示）*/}
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 2, mb: 2 }}>
                <Box sx={{ minWidth: 0 }}>
                  <Typography variant="h5" title={f.title} sx={{ fontWeight: 600, mb: 0.5, overflowWrap: 'anywhere' }}>{f.title}</Typography>
                  <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap' }}>
                    <Chip label={`#${f.id}`} size="small" sx={{ bgcolor: 'rgba(45, 107, 230, 0.10)', color: '#2D6BE6', fontSize: 12 }} />
                    <Chip label={sevLabel} size="small"
                      sx={{ bgcolor: rc.bg || 'rgba(255, 51, 51, 0.10)', color: rc.text || '#E62D2D', fontWeight: 600, fontSize: 12 }} />
                    {/* G-04 前端暴露：KEV/EPSS 优先级标注 —— 修复排序的核心依据 */}
                    {isKev ? (
                      <Chip
                        label="CISA KEV 在野利用"
                        size="small"
                        title="该 CVE 已被 CISA KEV 收录（确认存在在野利用），优先修复"
                        sx={{ bgcolor: 'rgba(230, 45, 45, 0.12)', color: '#E62D2D', fontWeight: 600, fontSize: 12 }}
                      />
                    ) : null}
                    {epssValue !== null ? (
                      <Chip
                        label={`EPSS ${(epssValue * 100).toFixed(1)}%`}
                        size="small"
                        title="FIRST EPSS 利用预测分：未来 30 天内被在野利用的概率估计"
                        sx={{
                          bgcolor: epssValue >= 0.5 ? 'rgba(255, 153, 0, 0.14)' : 'rgba(45, 107, 230, 0.10)',
                          color: epssValue >= 0.5 ? '#B36B00' : '#2D6BE6', fontSize: 12,
                        }}
                      />
                    ) : null}
                    {/* Q-03：AI 恶意包判定证据（置信度 + 模型来源），支撑 BLOCK 结论的人工复核 */}
                    {showAiEvidence ? (
                      <Chip
                        label={`AI 恶意置信度 ${(aiProb * 100).toFixed(1)}%`}
                        size="small"
                        title={
                          `AI 模型判定恶意概率 ${(aiProb * 100).toFixed(2)}%`
                          + (aiBenignProb !== null ? `，良性概率 ${(aiBenignProb * 100).toFixed(2)}%` : '')
                          + (aiModelPath ? `；模型：${aiModelPath}` : '')
                          + '。判定来自本地 NLP 模型（RoBERTa），可结合组件来源与行为证据复核'
                        }
                        sx={{
                          bgcolor: aiProb >= 0.9 ? 'rgba(230, 45, 45, 0.12)' : 'rgba(255, 153, 0, 0.14)',
                          color: aiProb >= 0.9 ? '#E62D2D' : '#B36B00', fontSize: 12,
                        }}
                      />
                    ) : null}
                    <AiSuggestionBadge findingId={f.id} />
                    <Button
                      size="small"
                      variant="outlined"
                      aria-label="generate-remediation-draft"
                      title={draftDisabledReason || '由 AI 生成修复建议草稿，需人工审核；不会改变本风险的状态'}
                      disabled={generatingDraft || (remediation.checked && !remediation.available)}
                      onClick={handleGenerateDraft}
                      startIcon={<AutoFixHighIcon sx={{ fontSize: 16 }} />}
                      sx={{ textTransform: 'none', borderRadius: 6, fontSize: 12, py: 0.25 }}
                    >
                      {generatingDraft ? '生成中...' : '生成修复建议草稿'}
                    </Button>
                    {draftNotice ? (
                      <Typography variant="caption" sx={{ color: 'error.main' }}>{draftNotice}</Typography>
                    ) : null}
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>组件: {f.componentName}@{f.componentVersion}</Typography>
                  </Box>
                </Box>
                <Box sx={{ display: 'flex', gap: 1, flexShrink: 0 }}>
                  <Button variant="contained" size="small" aria-label="confirm-finding"
                    onClick={() => handleReview('CONFIRMED')}
                    sx={{ textTransform: 'none', borderRadius: 6, whiteSpace: 'nowrap' }}>确认漏洞</Button>
                  <Button variant="outlined" size="small" color="error" aria-label="mark-false-positive"
                    onClick={() => handleReview('FALSE_POSITIVE')}
                    sx={{ textTransform: 'none', borderRadius: 6, whiteSpace: 'nowrap' }}>标记误报</Button>
                </Box>
              </Box>
              <Divider sx={{ my: 1.5 }} />
              {showAiEvidence ? (
                <>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 0.5 }}>AI 判定证据</Typography>
                  <Grid container spacing={2} sx={{ mb: 1.5 }}>
                    <Grid item xs={4}><Typography variant="caption" sx={{ color: 'text.secondary' }}>恶意概率</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{(aiProb * 100).toFixed(2)}%</Typography></Grid>
                    <Grid item xs={4}><Typography variant="caption" sx={{ color: 'text.secondary' }}>良性概率</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{aiBenignProb !== null ? `${(aiBenignProb * 100).toFixed(2)}%` : '--'}</Typography></Grid>
                    <Grid item xs={4}><Typography variant="caption" sx={{ color: 'text.secondary' }}>判定阈值</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>0.50（R-14 实测切换后）</Typography></Grid>
                  </Grid>
                  <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mb: 2 }}>
                    模型：{aiModelPath || '--'}。证据随 raw_json.extra_data 落库，可与组件来源（SOURCE_RISK）和威胁情报（MALICIOUS_001）交叉复核。
                  </Typography>
                </>
              ) : null}
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 0.5 }}>状态</Typography>
              <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2 }}>{f.status}</Typography>
              <Grid container spacing={2}>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>扫描任务</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>#{f.scanTaskId || '--'}</Typography></Grid>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>创建时间</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{f.createdAt ? formatDateTime(f.createdAt) : '--'}</Typography></Grid>
              </Grid>

              {/* Reviews section */}
              {f.reviews && f.reviews.length > 0 && (
                <>
                  <Divider sx={{ my: 1.5 }} />
                  <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 0.5 }}>复核记录</Typography>
                  {f.reviews.map((rv, i) => (
                    <Typography key={rv.id || i} variant="body2" sx={{ color: 'text.secondary' }}>
                      [{rv.status}] {rv.comment || ''} {rv.reviewer ? `- ${rv.reviewer}` : ''} {rv.createdAt ? formatDateTime(rv.createdAt) : ''}
                    </Typography>
                  ))}
                </>
              )}

              {/* Retests section */}
              {f.retests && f.retests.length > 0 && (
                <>
                  <Divider sx={{ my: 1.5 }} />
                  <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 0.5 }}>复测记录</Typography>
                  {f.retests.map((rt, i) => (
                    <Typography key={rt.id || i} variant="body2" sx={{ color: 'text.secondary' }}>
                      [{rt.result || rt.status}] {rt.comment || ''} {rt.createdAt ? formatDateTime(rt.createdAt) : ''}
                    </Typography>
                  ))}
                </>
              )}
            </CardContent>
          </Card>

          {/* VEX（漏洞可利用性）声明：与复核状态各自独立，仅管理员可改 */}
          <Card sx={{ borderRadius: 2, mb: 2.5 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>VEX 可利用性声明</Typography>
              <Alert severity="info" sx={{ mb: 2, fontSize: 12 }}>
                用于声明「该漏洞在本产品中是否实际可利用」。判定为「不受影响」必须给出理由，
                每次变更都会写入审计；报告与列表同时给出含豁免、不含豁免两套数字。
              </Alert>
              <Grid container spacing={2} sx={{ mb: 2 }}>
                <Grid item xs={12} sm={4}>
                  <TextField
                    select fullWidth size="small" label="VEX 状态"
                    value={vexStatus}
                    disabled={!isAdmin || vexSaving}
                    onChange={(e) => setVexStatus(e.target.value)}
                    inputProps={{ 'aria-label': 'vex-status' }}
                    helperText={isAdmin ? `当前生效：${vexStatus}` : '仅管理员可修改'}
                  >
                    {VEX_STATUS_OPTIONS.map((o) => (
                      <MenuItem key={o.value} value={o.value}>{o.label}</MenuItem>
                    ))}
                  </TextField>
                </Grid>
                <Grid item xs={12} sm={8}>
                  <TextField
                    select fullWidth size="small" label="判定理由（仅 NOT_AFFECTED 需要）"
                    value={vexJustification}
                    disabled={!isAdmin || vexSaving || vexStatus !== 'NOT_AFFECTED'}
                    onChange={(e) => setVexJustification(e.target.value)}
                    inputProps={{ 'aria-label': 'vex-justification' }}
                    helperText={vexStatus === 'NOT_AFFECTED' ? '必须选择理由，否则服务端会拒绝' : '仅「不受影响」需要理由'}
                  >
                    <MenuItem value="">（无）</MenuItem>
                    {VEX_JUSTIFICATION_OPTIONS.map((o) => (
                      <MenuItem key={o.value} value={o.value}>{o.label}</MenuItem>
                    ))}
                  </TextField>
                </Grid>
              </Grid>
              {vexNotice && <Alert severity={vexNotice.ok ? 'success' : 'error'} sx={{ mb: 2 }}>{vexNotice.text}</Alert>}
              <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mb: 1.5 }}>
                来源：{f.vexSource || '--'}
                {f.vexUpdatedBy ? ` · 由 ${f.vexUpdatedBy} 于 ${formatDateTime(f.vexUpdatedAt)} 更新` : ''}
              </Typography>
              <Button
                variant="contained" size="small"
                disabled={!isAdmin || vexSaving}
                onClick={handleSaveVex}
                aria-label="vex-save"
                sx={{ textTransform: 'none', borderRadius: 6 }}
              >
                {vexSaving ? '保存中...' : '保存 VEX 判定'}
              </Button>
            </CardContent>
          </Card>

          {/* Review / Retest action */}
          <Card sx={{ borderRadius: 2, mb: 2.5 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>执行操作</Typography>
              <Grid container spacing={2} sx={{ mb: 2 }}>
                <Grid item xs={4}>
                  <TextField select fullWidth size="small" label="复核结果" value={reviewStatus}
                    onChange={e => setReviewStatus(e.target.value)}>
                    <MenuItem value="CONFIRMED">确认漏洞</MenuItem>
                    <MenuItem value="FALSE_POSITIVE">标记误报</MenuItem>
                    <MenuItem value="FIXED">已修复</MenuItem>
                    <MenuItem value="WONT_FIX">不修复</MenuItem>
                  </TextField>
                </Grid>
              </Grid>
              <TextField fullWidth multiline rows={2} size="small" label="备注" value={reviewComment}
                onChange={e => setReviewComment(e.target.value)} sx={{ mb: 2 }} />
              <Box sx={{ display: 'flex', gap: 1 }}>
                <Button variant="contained" disabled={submitting} onClick={() => handleReview()}
                  sx={{ textTransform: 'none', borderRadius: 6 }}>
                  {submitting ? '提交中...' : '提交复核'}
                </Button>
                <Button variant="outlined" onClick={handleRetest}
                  sx={{ textTransform: 'none', borderRadius: 6 }}>
                  发起复测
                </Button>
              </Box>
            </CardContent>
          </Card>
        </Grid>

        {/* Right sidebar — Reviews timeline */}
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2, mb: 2.5 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 2 }}>时间线</Typography>
              {f.reviews && f.reviews.length > 0 ? (
                <Timeline sx={{ p: 0, m: 0 }}>
                  {f.reviews.map((rv, i) => (
                    <TimelineItem key={rv.id || i} sx={{ '&::before': { display: 'none' } }}>
                      <TimelineSeparator>
                        <TimelineDot sx={{ bgcolor: '#2D6BE6', m: 0 }} />
                        {i < f.reviews.length - 1 && <TimelineConnector />}
                      </TimelineSeparator>
                      <TimelineContent sx={{ py: 0, px: 2, mb: 1.5 }}>
                        <Typography variant="body2" sx={{ fontWeight: 500 }}>{rv.status}</Typography>
                        <Typography variant="caption" sx={{ color: 'text.secondary' }}>{rv.reviewer}{rv.createdAt ? ' | ' + formatDateTime(rv.createdAt) : ''}</Typography>
                      </TimelineContent>
                    </TimelineItem>
                  ))}
                </Timeline>
              ) : (
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>暂无记录</Typography>
              )}
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}