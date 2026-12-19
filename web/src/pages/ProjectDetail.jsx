import React, { useEffect, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Tabs from '@mui/material/Tabs'
import Tab from '@mui/material/Tab'
import Chip from '@mui/material/Chip'
import Button from '@mui/material/Button'
import Grid from '@mui/material/Grid'
import CircularProgress from '@mui/material/CircularProgress'
import Alert from '@mui/material/Alert'
import TextField from '@mui/material/TextField'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import MenuItem from '@mui/material/MenuItem'
import { formatDateTime } from '../utils'
import request from '../sdk/request'
import { fetchProjectRiskScore, fetchProjectRiskScoreHistory } from '../api/score'
import { changeProjectStatus, PROJECT_STATUS_LABELS, PROJECT_STATUS_TRANSITIONS, PROJECT_STATUS_COLORS } from '../api/projects'
import { Permission } from '../access/permissions'
import { usePermissions as usePermissionsHook } from '../hooks/usePermissions'
import ProjectStageTimeline from './ProjectStageTimeline'
import ProjectExceptionCard from './ProjectExceptionCard'

const BASIS_LABELS = {
  BOTH: '技术 + 管理',
  TECHNICAL_ONLY: '仅技术维度',
  MANAGEMENT_ONLY: '仅管理维度',
  NONE: '无数据',
}

const LEVEL_COLORS = {
  低风险: 'success',
  中低风险: 'info',
  中风险: 'warning',
  较高风险: 'warning',
  高风险: 'error',
}

/** 趋势行时间：MM-DD HH:mm（本机时区；无效时间原样不显示）。 */
function formatTrendTime(iso) {
  if (!iso) return '--'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '--'
  const pad = (n) => String(n).padStart(2, '0')
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function formatScore(value) {
  if (value === null || value === undefined || value === '') return '--'
  const n = Number(value)
  if (!Number.isFinite(n)) return String(value)
  return String(Math.round(n * 100) / 100)
}

function TabPanel({ children, value, index }) {
  return value === index ? <Box sx={{ py: 2 }}>{children}</Box> : null
}

export default function ProjectDetail() {
  const { projectId } = useParams()
  const navigate = useNavigate()
  const [tab, setTab] = React.useState(0)
  const { has, loading: permissionsLoading } = usePermissionsHook()
  const canEdit = !permissionsLoading && has(Permission.PROJECT_EDIT)
  const [project, setProject] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [riskScore, setRiskScore] = useState(null)
  const [riskLoading, setRiskLoading] = useState(true)
  const [riskError, setRiskError] = useState('')
  // 评分历史趋势：独立加载，失败只降级为细微提示，不影响主评分卡
  const [riskHistory, setRiskHistory] = useState([])
  const [riskHistoryError, setRiskHistoryError] = useState('')
  // 项目状态六态流转（P1）：推进控件（project:edit gated）+ 原因输入 + 409 可读展示
  const [statusAdvanceOpen, setStatusAdvanceOpen] = useState(false)
  const [statusTarget, setStatusTarget] = useState('')
  const [statusReason, setStatusReason] = useState('')
  const [statusError, setStatusError] = useState('')
  const [statusAdvancing, setStatusAdvancing] = useState(false)

  useEffect(() => {
    let mounted = true
    setLoading(true)
    request.get('/projects/' + projectId)
      .then(res => { if (mounted) setProject(res.data) })
      .catch(err => { if (mounted) setError(err.message || '加载项目失败') })
      .finally(() => { if (mounted) setLoading(false) })
    return () => { mounted = false }
  }, [projectId])

  // 统一风险评分独立加载：失败不影响项目头部与标签页，只在评分卡内展示错误。
  useEffect(() => {
    let mounted = true
    setRiskLoading(true)
    setRiskError('')
    fetchProjectRiskScore(projectId)
      .then(data => { if (mounted) setRiskScore(data) })
      .catch(err => {
        if (mounted) {
          setRiskScore(null)
          setRiskError(err.message || '风险评分加载失败')
        }
      })
      .finally(() => { if (mounted) setRiskLoading(false) })
    return () => { mounted = false }
  }, [projectId])

  // 历史趋势独立加载：快照只在 basis != NONE 时存在，无快照 = 暂无历史（空态而非错误）
  useEffect(() => {
    let mounted = true
    setRiskHistoryError('')
    fetchProjectRiskScoreHistory(projectId, 10)
      .then(data => { if (mounted) setRiskHistory(data.items || []) })
      .catch(err => { if (mounted) setRiskHistoryError(err.message || '趋势历史加载失败') })
    return () => { mounted = false }
  }, [projectId])

  /** 状态推进（P1 六态）：合法目标从 PROJECT_STATUS_TRANSITIONS 取；409 文案进错误区。 */
  const submitStatusChange = async () => {
    if (!statusTarget) return
    setStatusAdvancing(true)
    setStatusError('')
    try {
      await changeProjectStatus(projectId, {
        status: statusTarget,
        reason: statusReason.trim() || undefined,
      })
      setStatusAdvanceOpen(false)
      setStatusTarget('')
      setStatusReason('')
      const res = await request.get('/projects/' + projectId)
      setProject(res.data)
    } catch (err) {
      setStatusError(err.message || '状态推进失败')
    } finally {
      setStatusAdvancing(false)
    }
  }

  if (loading) return <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}><CircularProgress /></Box>
  if (error) return <Box sx={{ p: 3 }}><Alert severity="error">{error}</Alert></Box>
  if (!project) return null

  const riskCounts = riskScore?.technical?.counts || {}
  const riskWeightTechnical = Number(riskScore?.weights?.technical ?? 0.6)
  const riskWeightManagement = Number(riskScore?.weights?.management ?? 0.4)
  const hasRiskScore = riskScore != null && riskScore.basis !== 'NONE' && riskScore.score != null

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/projects')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>
        返回项目列表
      </Button>
      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <Box>
              <Typography variant="h4" sx={{ fontWeight: 600 }}>{project.name || projectId}</Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mt: 0.5, flexWrap: 'wrap' }}>
                {/* 项目状态六态 chip（P1）+ 推进入口（project:edit gated） */}
                <Chip size="small"
                  color={PROJECT_STATUS_COLORS[project.status] || 'default'}
                  label={PROJECT_STATUS_LABELS[project.status] || project.status || '进行中'}
                  data-testid="project-status-chip" />
                {canEdit && (project.status === 'DRAFT' || (PROJECT_STATUS_TRANSITIONS[project.status] || []).length > 0) && (
                  <Button size="small" variant="outlined" sx={{ textTransform: 'none' }}
                    data-testid="project-status-advance-open"
                    onClick={() => { setStatusAdvanceOpen(true); setStatusTarget(''); setStatusReason(''); setStatusError('') }}>
                    状态推进
                  </Button>
                )}
              </Box>
              <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.5 }}>
                {project.code ? `编号: ${project.code}` : ''}
                {project.updatedAt ? ` | 最后更新: ${formatDateTime(project.updatedAt)}` : ''}
              </Typography>
              {project.supplierName && (
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                  供应商: {project.supplierName}
                </Typography>
              )}
              {project.customerId && (
                <Chip
                  size="small"
                  label={`所属客户: ${project.customerName || '--'}`}
                  onClick={() => navigate(`/customers/${project.customerId}`)}
                  sx={{ mt: 0.5, cursor: 'pointer', fontSize: 12 }}
                />
              )}
            </Box>
            <Box sx={{ display: 'flex', gap: 1 }}>
              <Button variant="contained" onClick={() => navigate('/scans?projectId=' + project.id)} sx={{ textTransform: 'none', borderRadius: 6 }}>
                发起扫描
              </Button>
            </Box>
          </Box>
          {project.description && (
            <Typography variant="body2" sx={{ color: 'text.secondary', mt: 1 }}>{project.description}</Typography>
          )}
        </CardContent>
      </Card>
      {/* 项目状态六态推进（P1）：合法目标只展示矩阵内选项；非法跃迁 409 文案进错误区 */}
      <Dialog open={statusAdvanceOpen} onClose={() => !statusAdvancing && setStatusAdvanceOpen(false)} maxWidth="xs" fullWidth>
        <DialogTitle>项目状态推进</DialogTitle>
        <DialogContent>
          {statusError && (
            <Alert severity="error" sx={{ mb: 2 }} data-testid="project-status-error">{statusError}</Alert>
          )}
          <TextField
            select fullWidth label="目标状态" size="small" sx={{ mt: 1, mb: 2 }}
            value={statusTarget}
            onChange={(e) => setStatusTarget(e.target.value)}
            inputProps={{ 'data-testid': 'project-status-target-select' }}
          >
            {(PROJECT_STATUS_TRANSITIONS[project.status] || []).map((target) => (
              <MenuItem key={target} value={target}>
                {PROJECT_STATUS_LABELS[target] || target}
              </MenuItem>
            ))}
          </TextField>
          <TextField
            fullWidth label="原因（可选，审计留痕）" size="small" multiline minRows={2}
            value={statusReason}
            onChange={(e) => setStatusReason(e.target.value)}
            inputProps={{ 'data-testid': 'project-status-reason-input' }}
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setStatusAdvanceOpen(false)} disabled={statusAdvancing}>取消</Button>
          <Button variant="contained" disabled={statusAdvancing || !statusTarget}
            data-testid="project-status-advance-submit"
            onClick={submitStatusChange}>
            {statusAdvancing ? '推进中…' : '确认推进'}
          </Button>
        </DialogActions>
      </Dialog>
      <Card sx={{ borderRadius: 2, mb: 2 }} data-testid="risk-score-card">
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 1 }}>
            <Typography variant="h6" sx={{ fontWeight: 600 }}>统一风险评分</Typography>
            {!riskLoading && !riskError && hasRiskScore && (
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                <Typography variant="h4" sx={{ fontWeight: 700 }} data-testid="risk-score-value">
                  {formatScore(riskScore.score)} / 100
                </Typography>
                {riskScore.level && (
                  <Chip size="small" label={riskScore.level} color={LEVEL_COLORS[riskScore.level] || 'default'} />
                )}
                <Chip size="small" variant="outlined" label={`依据: ${BASIS_LABELS[riskScore.basis] || riskScore.basis || '--'}`} />
              </Box>
            )}
          </Box>
          {riskLoading && (
            <Box sx={{ display: 'flex', justifyContent: 'center', py: 3 }} data-testid="risk-score-loading">
              <CircularProgress size={28} />
            </Box>
          )}
          {!riskLoading && riskError && (
            <Alert severity="error" sx={{ mt: 2 }} data-testid="risk-score-error">{riskError}</Alert>
          )}
          {!riskLoading && !riskError && !hasRiskScore && (
            <Typography variant="body2" sx={{ py: 2, color: 'text.secondary' }}>暂无评估数据</Typography>
          )}
          {!riskLoading && !riskError && hasRiskScore && (
            <Grid container spacing={2} sx={{ mt: 1 }}>
              <Grid item xs={12} md={6}>
                <Card variant="outlined" sx={{ borderRadius: 2, height: '100%' }}>
                  <CardContent>
                    <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <Typography variant="subtitle2" sx={{ color: 'text.secondary' }}>技术维度</Typography>
                      <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{formatScore(riskScore.technical?.score ?? 0)}</Typography>
                    </Box>
                    <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', mt: 1 }}>
                      <Chip size="small" variant="outlined" color="error" label={`严重 ${riskCounts.critical ?? 0}`} />
                      <Chip size="small" variant="outlined" color="warning" label={`高危 ${riskCounts.high ?? 0}`} />
                      <Chip size="small" variant="outlined" label={`中危 ${riskCounts.medium ?? 0}`} />
                      <Chip size="small" variant="outlined" label={`低危 ${riskCounts.low ?? 0}`} />
                    </Box>
                    <Typography variant="caption" sx={{ display: 'block', mt: 1, color: 'text.secondary' }}>
                      已处置 {riskScore.technical?.resolved ?? 0} / 共 {riskScore.technical?.total ?? 0}
                    </Typography>
                  </CardContent>
                </Card>
              </Grid>
              <Grid item xs={12} md={6}>
                <Card variant="outlined" sx={{ borderRadius: 2, height: '100%' }}>
                  <CardContent>
                    <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <Typography variant="subtitle2" sx={{ color: 'text.secondary' }}>管理维度</Typography>
                      {riskScore.management && (
                        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{formatScore(riskScore.management.score)}</Typography>
                      )}
                    </Box>
                    {riskScore.management ? (
                      <>
                        <Typography variant="body2" sx={{ mt: 1 }}>
                          得分率 {formatScore(riskScore.management.scoreRate)}%
                        </Typography>
                        <Typography variant="caption" sx={{ display: 'block', mt: 0.5, color: 'text.secondary' }}>
                          结论: {riskScore.management.conclusion || '--'}
                        </Typography>
                      </>
                    ) : (
                      <Typography variant="body2" sx={{ mt: 1, color: 'text.secondary' }}>暂无管理评估</Typography>
                    )}
                  </CardContent>
                </Card>
              </Grid>
              <Grid item xs={12}>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                  权重：技术 {Math.round(riskWeightTechnical * 100)}% / 管理 {Math.round(riskWeightManagement * 100)}%
                </Typography>
              </Grid>
            </Grid>
          )}
          {/* 历史趋势：快照只在有评分（basis != NONE）时存在；失败降级为细微提示，不弹错误 */}
          {!riskLoading && !riskError && hasRiskScore && (
            <Box sx={{ mt: 2 }} data-testid="risk-trend">
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                风险分趋势（越高越危险）
              </Typography>
              {riskHistory.length === 0 ? (
                <Typography variant="caption" sx={{ display: 'block', mt: 0.5, color: 'text.secondary' }}>
                  {riskHistoryError || '暂无历史'}
                </Typography>
              ) : (
                <Box sx={{ display: 'flex', flexDirection: 'column', mt: 0.5 }}>
                  {riskHistory.map((item, index) => (
                    <Box key={item.computedAt || index} sx={{ display: 'flex', alignItems: 'center', gap: 1.5, py: 0.25 }}>
                      <Typography variant="caption" sx={{ color: 'text.secondary', minWidth: 90 }}>
                        {formatTrendTime(item.computedAt)}
                      </Typography>
                      <Typography variant="body2" sx={{ fontWeight: 600, minWidth: 36 }}>
                        {formatScore(item.score)}
                      </Typography>
                      {item.level && (
                        <Chip size="small" label={item.level} color={LEVEL_COLORS[item.level] || 'default'} />
                      )}
                      <Typography variant="caption" sx={{ color: 'text.disabled' }}>
                        技术 {formatScore(item.technicalScore)} / 管理 {formatScore(item.managementScore)}
                      </Typography>
                    </Box>
                  ))}
                </Box>
              )}
            </Box>
          )}
        </CardContent>
      </Card>
      {/* 评估阶段时间线（2026-12-18 P0 编排骨架）：独立加载失败不破坏项目页 */}
      <Card sx={{ borderRadius: 2, mb: 2 }} data-testid="project-stage-card">
        <CardContent>
          <ProjectStageTimeline projectId={projectId} />
        </CardContent>
      </Card>
      {/* 例外审批卡片（2026-12-19 P2-b）：独立加载失败不破坏项目页 */}
      <Card sx={{ borderRadius: 2, mb: 2 }} data-testid="project-exception-card">
        <CardContent>
          <ProjectExceptionCard projectId={projectId} />
        </CardContent>
      </Card>
      <Card sx={{ borderRadius: 2 }}>
        <Tabs value={tab} onChange={(e, v) => setTab(v)} sx={{ px: 2, borderBottom: '1px solid', borderColor: 'divider' }}>
          {['概览', '扫描', '资产', 'SBOM', '风险', '成员'].map((t, i) => (
            <Tab key={i} label={t} sx={{ textTransform: 'none', fontSize: 14, fontWeight: 500 }} />
          ))}
        </Tabs>
        <CardContent>
          <TabPanel value={tab} index={0}>
            <Grid container spacing={2}>
              {[
                { label: '项目状态', value: project.status || 'ACTIVE' },
                { label: '创建时间', value: formatDateTime(project.createdAt) },
                { label: '最后更新', value: formatDateTime(project.updatedAt) },
              ].map((s, i) => (
                <Grid item xs={6} sm={3} key={i}>
                  <Card variant="outlined" sx={{ borderRadius: 2 }}>
                    <CardContent sx={{ textAlign: 'center', py: 2 }}>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{s.label}</Typography>
                      <Typography variant="body2" sx={{ fontWeight: 600, mt: 0.5 }}>{s.value}</Typography>
                    </CardContent>
                  </Card>
                </Grid>
              ))}
            </Grid>
          </TabPanel>
          <TabPanel value={tab} index={1}>
            <Typography variant="body2" sx={{ color: 'text.secondary', py: 4, textAlign: 'center' }}>
              <Button onClick={() => navigate('/scans?projectId=' + project.id)}>查看扫描任务</Button>
            </Typography>
          </TabPanel>
          <TabPanel value={tab} index={2}>
            <Typography variant="body2" sx={{ color: 'text.secondary', py: 4, textAlign: 'center' }}>
              资产清单 — 功能开发中
            </Typography>
          </TabPanel>
          <TabPanel value={tab} index={3}>
            <Typography variant="body2" sx={{ color: 'text.secondary', py: 4, textAlign: 'center' }}>
              <Button onClick={() => navigate('/sbom?projectId=' + project.id)}>查看 SBOM</Button>
            </Typography>
          </TabPanel>
          <TabPanel value={tab} index={4}>
            <Typography variant="body2" sx={{ color: 'text.secondary', py: 4, textAlign: 'center' }}>
              <Button onClick={() => navigate('/risks?projectId=' + project.id)}>查看风险</Button>
            </Typography>
          </TabPanel>
          <TabPanel value={tab} index={5}>
            <Typography variant="body2" sx={{ color: 'text.secondary', py: 4, textAlign: 'center' }}>
              成员管理 — 功能开发中
            </Typography>
          </TabPanel>
        </CardContent>
      </Card>
    </Box>
  )
}
