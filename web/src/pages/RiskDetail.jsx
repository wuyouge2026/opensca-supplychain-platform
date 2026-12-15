import React, { useState, useEffect } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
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
import { createRemediationDraft, getRemediationStatus, updateFindingVex } from '../api/client';
import { usePermissions } from '../hooks/usePermissions';
import { Permission } from '../access/permissions';
import { RISK_COLORS, formatDateTime } from '../utils';
import request from '../sdk/request'

const severityMap = { critical: '极危', high: '高危', medium: '中危', low: '低危', info: '信息' }
const severityColor = { critical: '#F5222D', high: '#FA8C16', medium: 'var(--os-accent)', low: '#52C41A', info: '#8C8C8C' }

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

// 复测结论的中文标签：P0-3 之后后端会给出 INCONCLUSIVE（引擎未覆盖，无法判定），
// 直接渲染原始枚举值会让用户看到一串英文。未收录的值原样回落，不吞掉信息。
const RETEST_RESULT_LABELS = {
  FIXED: '已修复',
  STILL_PRESENT: '仍存在',
  INCONCLUSIVE: '无法判定（引擎未覆盖）',
  UNKNOWN: '未知',
}

function retestResultLabel(result) {
  if (!result) return ''
  return RETEST_RESULT_LABELS[result] || result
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
  const [reviewNotice, setReviewNotice] = useState(null)
  // 动作权限（fail-closed）：加载中或拉取失败时 has() 为 false，按钮不渲染。
  // 复核 / 复测是两个独立开关，各自判定，不按角色推断。
  // `isAdmin` 同样来自这里：VEX 是**管理员专属**写入口，后端只有 AdminGuard、没有动作权限码，
  // 所以只能按角色集合判（C5 / R24 的 `roles.includes('ADMIN')`），不再裸判单值 role。
  const { has, isAdmin } = usePermissions()
  const canReview = has(Permission.FINDING_REVIEW)
  const canRetest = has(Permission.FINDING_RETEST)
  // 草稿生成会落库（POST /api/ai/findings/{id}/remediation-drafts），服务端按
  // remediation:draft 判定；前端必须用同一个码隐藏入口，否则点下去就是 403
  const canDraftRemediation = has(Permission.REMEDIATION_DRAFT)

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

  const handleReview = async () => {
    setSubmitting(true)
    try {
      const res = await request.post('/findings/' + riskId + '/review', {
        reviewer: localStorage.getItem('user') ? JSON.parse(localStorage.getItem('user')).username || '' : '',
        status: reviewStatus,
        comment: reviewComment,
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
  // 提交复核（确认漏洞/标记误报）：POST /findings/{id}/review {status}
  // 合并轮该实现曾丢失（按钮存在但 handleSubmit 未定义）——按测试契约恢复。
  const handleSubmit = async (status) => {
    setReviewNotice(null)
    try {
      const res = await request.post(`/findings/${riskId}/review`, { status })
      setFinding(res.data)
      setReviewNotice({ ok: true, text: '复核已提交' })
    } catch (err) {
      setReviewNotice({ ok: false, text: err.message || '复核提交失败' })
    }
  }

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
      setDraftNotice(err.message || '生成修复建议失败')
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
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', mb: 2 }}>
                <Box>
                  <Typography variant="h5" sx={{ fontWeight: 600, mb: 0.5 }}>{f.title}</Typography>
                  <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap' }}>
                    <Chip label={`#${f.id}`} size="small" sx={{ bgcolor: 'var(--os-accent-light)', color: 'var(--os-accent)', fontSize: 12 }} />
                    <Chip label={sevLabel} size="small"
                      sx={{ bgcolor: rc.bg || '#FFF1F0', color: rc.text || '#CF1322', fontWeight: 600, fontSize: 12 }} />
                    <AiSuggestionBadge findingId={f.id} />
                    {canDraftRemediation && (
                      <>
                        <Button
                          size="small"
                          variant="outlined"
                          aria-label="generate-remediation-draft"
                          title={draftDisabledReason || '由 AI 生成修复建议，需人工审核；不会改变本风险的状态'}
                          disabled={generatingDraft || (remediation.checked && !remediation.available)}
                          onClick={handleGenerateDraft}
                          startIcon={<AutoFixHighIcon sx={{ fontSize: 16 }} />}
                          sx={{ textTransform: 'none', borderRadius: 6, fontSize: 12, py: 0.25 }}
                        >
                          {generatingDraft ? '生成中...' : '生成修复建议'}
                        </Button>
                        {draftNotice ? (
                          <Typography variant="caption" sx={{ color: 'error.main' }}>{draftNotice}</Typography>
                        ) : null}
                      </>
                    )}
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>组件: {f.componentName}@{f.componentVersion}</Typography>
                  </Box>
                </Box>
                {canReview && (
                  <Box sx={{ display: 'flex', gap: 1 }}>
                    <Button variant="contained" size="small"
                      aria-label="confirm-finding"
                      onClick={() => handleSubmit('CONFIRMED')}
                      sx={{ textTransform: 'none', borderRadius: 6 }}>确认漏洞</Button>
                    <Button variant="outlined" size="small" color="error"
                      aria-label="mark-false-positive"
                      onClick={() => handleSubmit('FALSE_POSITIVE')}
                      sx={{ textTransform: 'none', borderRadius: 6 }}>标记误报</Button>
                  </Box>
                )}
              </Box>
              {reviewNotice && (
                <Typography variant="caption"
                  sx={{ color: reviewNotice.ok ? 'success.main' : 'error.main', display: 'block', mb: 1 }}>
                  {reviewNotice.text}
                </Typography>
              )}
              <Divider sx={{ my: 1.5 }} />
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 0.5 }}>状态</Typography>
              <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2 }}>{f.status}</Typography>
              {f.result && (
                <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2 }}>
                  复测结论：{retestResultLabel(f.result)}
                </Typography>
              )}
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
                      [{rt.status}]{rt.result ? ` 复测结论：${retestResultLabel(rt.result)}` : ''} {rt.comment || ''} {rt.createdAt ? formatDateTime(rt.createdAt) : ''}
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

          {/* Review / Retest action：两个动作权限各自独立，没有对应权限就整块不展示
              （隐藏而不是 disabled——置灰会让人以为功能坏了） */}
          {(canReview || canRetest) && (
            <Card sx={{ borderRadius: 2, mb: 2.5 }}>
              <CardContent>
                <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>执行操作</Typography>
                {canReview && (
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
                )}
                {canReview && (
                  <TextField fullWidth multiline rows={2} size="small" label="备注" value={reviewComment}
                    onChange={e => setReviewComment(e.target.value)} sx={{ mb: 2 }} />
                )}
                <Box sx={{ display: 'flex', gap: 1 }}>
                  {canReview && (
                    <Button variant="contained" disabled={submitting} onClick={handleReview}
                      sx={{ textTransform: 'none', borderRadius: 6 }}>
                      {submitting ? '提交中...' : '提交复核'}
                    </Button>
                  )}
                  {canRetest && (
                    <Button variant="outlined" onClick={handleRetest}
                      sx={{ textTransform: 'none', borderRadius: 6 }}>
                      发起复测
                    </Button>
                  )}
                </Box>
              </CardContent>
            </Card>
          )}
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
                        <TimelineDot sx={{ bgcolor: 'var(--os-accent)', m: 0 }} />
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