import React, { useState, useEffect } from 'react';
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Typography from '@mui/material/Typography'
import Box from '@mui/material/Box'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Dialog from '@mui/material/Dialog'
import Alert from '@mui/material/Alert'
import Select from '@mui/material/Select'
import MenuItem from '@mui/material/MenuItem'
import FormControl from '@mui/material/FormControl'
import InputLabel from '@mui/material/InputLabel'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import Stepper from '@mui/material/Stepper'
import Step from '@mui/material/Step'
import StepLabel from '@mui/material/StepLabel'
import Radio from '@mui/material/Radio'
import RadioGroup from '@mui/material/RadioGroup'
import FormControlLabel from '@mui/material/FormControlLabel'
import FormGroup from '@mui/material/FormGroup'
import Checkbox from '@mui/material/Checkbox'
import CircularProgress from '@mui/material/CircularProgress'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import AddIcon from '@mui/icons-material/Add'
import VisibilityIcon from '@mui/icons-material/Visibility'
import { useNavigate } from 'react-router-dom';
import { fetchReports, fetchCustomers, fetchProjects, getReportDownloadUrl, downloadWithAuth, generateCompositeReport, generateProjectReport, fetchChecklistAssessments } from '../api/client';
import { formatDateTime } from '../utils';

const steps = ['选择项目', '选择格式']

export default function ReportCenter() {
  const navigate = useNavigate()
  const [reports, setReports] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  // 客户维度筛选（R2）：三类报告（技术/综合/整体）混排，按客户聚合查看
  const [customers, setCustomers] = useState([])
  const [customerFilter, setCustomerFilter] = useState('')
  // 项目筛选（B2）：报告表无 project_id，后端经 scan_task / checklist_assessment 归属项目
  const [projects, setProjects] = useState([])
  const [projectFilter, setProjectFilter] = useState('')

  const reportFilters = () => {
    const f = {}
    if (customerFilter) f.customerId = customerFilter
    if (projectFilter) f.projectId = projectFilter
    return f
  }

  const reloadReports = () => fetchReports(reportFilters())

  useEffect(() => {
    fetchCustomers()
      .then(list => setCustomers(Array.isArray(list) ? list : []))
      .catch(() => setCustomers([])) // 客户列表失败不阻塞报告列表（降级为“全部客户”）
    // 项目列表失败同理：降级为「全部项目」
    fetchProjects()
      .then(list => setProjects(Array.isArray(list) ? list : []))
      .catch(() => setProjects([]))
  }, [])

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError('')
    fetchReports(reportFilters()).then(data => {
      if (!cancelled && data) setReports(data)
    }).catch(err => {
      if (!cancelled) setError(err.message || '加载报告失败')
    }).finally(() => {
      if (!cancelled) setLoading(false)
    })
    return () => { cancelled = true }
  }, [customerFilter, projectFilter])
  const [dialogOpen, setDialogOpen] = useState(false)
  const [activeStep, setActiveStep] = useState(0)
  const [selectedProject, setSelectedProject] = useState('')
  const [formats, setFormats] = useState({ HTML: false, PDF: false, JSON: false })
  const [generating, setGenerating] = useState(false)
  const [wizardError, setWizardError] = useState('')
  // 生成成功但后端有部分格式失败（如 PDF 缺 Playwright）：离开对话框后仍在页面顶部可见
  const [generateNotice, setGenerateNotice] = useState('')

  const resetWizard = () => {
    setActiveStep(0)
    setSelectedProject('')
    setFormats({ HTML: false, PDF: false, JSON: false })
    setWizardError('')
  }

  const openWizard = () => {
    resetWizard()
    setGenerateNotice('')
    setDialogOpen(true)
  }

  const handleNext = () => {
    if (activeStep < 1) setActiveStep(prev => prev + 1)
    else handleGenerate()
  }
  const handleBack = () => setActiveStep(prev => Math.max(0, prev - 1))

  const handleGenerate = async () => {
    if (generating) return
    const selectedFormats = Object.entries(formats)
      .filter(([, checked]) => checked)
      .map(([key]) => key.toLowerCase())
    if (!selectedProject || selectedFormats.length === 0) return
    setGenerating(true)
    setWizardError('')
    setGenerateNotice('')
    try {
      // 真接口：POST /projects/{projectId}/reports；报告行由后端登记，列表刷新后可见
      const res = await generateProjectReport(selectedProject, { formats: selectedFormats })
      const failures = Array.isArray(res?.failures) ? res.failures : []
      if (failures.length > 0) {
        // 部分失败必须显式告知用户：哪些格式没生成、为什么
        const detail = failures
          .map(f => `${String(f.format || '').toUpperCase()}（${f.reason || '原因未知'}）`)
          .join('、')
        setGenerateNotice(`以下格式未生成：${detail}`)
      }
      setDialogOpen(false)
      resetWizard()
      try {
        const fresh = await reloadReports()
        if (fresh) setReports(fresh)
      } catch (err) {
        setError(err.message || '刷新报告列表失败')
      }
    } catch (err) {
      // 保持对话框打开并展示后端可读错误，不伪装成功
      setWizardError(err.message || '生成报告失败')
    } finally {
      setGenerating(false)
    }
  }

  // ── 综合报告（技术检测 × 检测表）：选择评估作业 → POST /projects/{id}/reports/composite ──
  const [compositeOpen, setCompositeOpen] = useState(false)
  const [compositeLoading, setCompositeLoading] = useState(false)
  const [compositeError, setCompositeError] = useState('')
  const [compositeSuccess, setCompositeSuccess] = useState('')
  const [assessments, setAssessments] = useState([])
  const [selectedAssessment, setSelectedAssessment] = useState('')

  const openComposite = () => {
    setCompositeOpen(true)
    setCompositeError('')
    setCompositeSuccess('')
    setSelectedAssessment('')
    fetchChecklistAssessments()
      .then(data => setAssessments(Array.isArray(data) ? data : []))
      .catch(err => setCompositeError(err.message || '加载评估作业失败'))
  }

  const handleCompositeGenerate = async () => {
    const target = assessments.find(a => String(a.assessmentId) === String(selectedAssessment))
    if (!target) {
      setCompositeError('请选择评估作业')
      return
    }
    setCompositeLoading(true)
    setCompositeError('')
    try {
      await generateCompositeReport(target.projectId, { assessmentId: target.assessmentId })
      setCompositeSuccess(`已开始生成综合报告（作业 #${target.assessmentId}），完成后在列表中下载`)
      setCompositeOpen(false)
      const fresh = await reloadReports()
      if (fresh) setReports(fresh)
    } catch (err) {
      setCompositeError(err.message || '生成综合报告失败')
    } finally {
      setCompositeLoading(false)
    }
  }

  const statusColor = (status) => {
    if (status === '已完成' || status === 'ready') return { bg: '#f0fdf4', color: '#16a34a' }
    if (status === '生成中') return { bg: '#eff6ff', color: '#2563eb' }
    return { bg: '#f1f5f9', color: '#64748b' }
  }

  const normalizeReport = (report) => ({
    ...report,
    displayName: report.name || `${report.businessTaskId || report.scanTaskId || 'scan'} 报告`,
    generatedAt: report.createdAt || report.generated,
    status: report.status || '已完成',
    formatText: (report.format || 'file').toUpperCase(),
  })

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Typography variant="h5" sx={{ fontWeight: 600 }}>报告中心</Typography>
        <Box sx={{ display: 'flex', gap: 1, alignItems: 'center' }}>
          <FormControl size="small" sx={{ minWidth: 180 }}>
            <InputLabel id="report-customer-filter-label">客户</InputLabel>
            {/* displayEmpty：值为空串时 MUI 默认不渲染显示文本，需它才能显示「全部客户」 */}
            <Select
              labelId="report-customer-filter-label"
              label="客户"
              displayEmpty
              value={customerFilter}
              onChange={(e) => setCustomerFilter(e.target.value)}
              SelectDisplayProps={{ 'data-testid': 'report-customer-filter' }}
            >
              <MenuItem value="">全部客户</MenuItem>
              {customers.map(c => (
                <MenuItem key={c.id} value={String(c.id)}>{c.name}</MenuItem>
              ))}
            </Select>
          </FormControl>
          <FormControl size="small" sx={{ minWidth: 180 }}>
            <InputLabel id="report-project-filter-label">项目</InputLabel>
            <Select
              labelId="report-project-filter-label"
              label="项目"
              displayEmpty
              value={projectFilter}
              onChange={(e) => setProjectFilter(e.target.value)}
              SelectDisplayProps={{ 'data-testid': 'report-project-filter' }}
            >
              <MenuItem value="">全部项目</MenuItem>
              {projects.map(p => (
                <MenuItem key={p.id} value={String(p.id)}>{p.name}</MenuItem>
              ))}
            </Select>
          </FormControl>
          <Button variant="outlined" onClick={openComposite} sx={{ textTransform: 'none' }}>
            生成综合报告
          </Button>
          <Button variant="contained" startIcon={<AddIcon />} onClick={openWizard} sx={{ textTransform: 'none' }}>
            生成报告
          </Button>
        </Box>
      </Box>

      {compositeSuccess && (
        <Alert severity="success" onClose={() => setCompositeSuccess('')} sx={{ mb: 2 }}>
          {compositeSuccess}
        </Alert>
      )}

      {generateNotice && (
        <Alert severity="warning" onClose={() => setGenerateNotice('')} sx={{ mb: 2 }}>
          {generateNotice}
        </Alert>
      )}

      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ fontWeight: 600 }}>报告名称</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>客户</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>生成时间</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>格式</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>状态</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {loading && (
                <TableRow>
                  <TableCell colSpan={6} align="center" sx={{ py: 5 }}>
                    <CircularProgress size={28} />
                  </TableCell>
                </TableRow>
              )}
              {!loading && reports.length === 0 && (
                <TableRow>
                  <TableCell colSpan={6} align="center" sx={{ py: 5, color: error ? 'error.main' : 'text.secondary' }}>{error || '暂无报告'}</TableCell>
                </TableRow>
              )}
              {!loading && reports.map((raw, i) => {
                const r = normalizeReport(raw)
                const sc = statusColor(r.status)
                return (
                  <TableRow key={r.id || i}>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>{r.displayName}</Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{r.businessTaskId || `任务 #${r.scanTaskId || '--'}`}</Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontSize: 13 }}>{r.customerName || '--'}</Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontSize: 13 }}>{formatDateTime(r.generatedAt)}</Typography>
                    </TableCell>
                    <TableCell>
                      <Chip label={r.formatText} size="small" variant="outlined" sx={{ fontSize: 11 }} />
                    </TableCell>
                    <TableCell>
                      <Chip label={r.status} size="small" sx={{ bgcolor: sc.bg, color: sc.color, fontSize: 11, fontWeight: 500 }} />
                    </TableCell>
                    <TableCell>
                      <Box sx={{ display: 'flex', gap: 0.5 }}>
                        <Button size="small" variant="outlined" disabled={!r.id} startIcon={<VisibilityIcon />} onClick={() => navigate(`/reports/${r.id}/preview`)} sx={{ textTransform: 'none', fontSize: 12 }}>查看</Button>
                        <Button size="small" variant="text" disabled={!r.id} startIcon={<FileDownloadIcon />} onClick={() => r.id && downloadWithAuth(getReportDownloadUrl(r.id))} sx={{ textTransform: 'none', fontSize: 12 }}>下载</Button>
                      </Box>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      {/* Composite Report（技术检测 × 检测表合并报告）：选评估作业 → 编排到扫描服务渲染 */}
      <Dialog open={compositeOpen} onClose={() => !compositeLoading && setCompositeOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>生成综合报告</DialogTitle>
        <DialogContent>
          <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2 }}>
            综合报告合并技术检测（SBOM/漏洞/可达性等）与检测表评估（A/B/C 模块符合度），
            首页给出双结论卡与综合判定。选择一个检测表评估作业作为锚点：
          </Typography>
          {compositeError && <Alert severity="error" sx={{ mb: 2 }}>{compositeError}</Alert>}
          <FormControl fullWidth size="small">
            <InputLabel id="composite-assessment-label">评估作业</InputLabel>
            <Select
              labelId="composite-assessment-label"
              label="评估作业"
              value={selectedAssessment}
              onChange={(e) => setSelectedAssessment(e.target.value)}
              disabled={compositeLoading}
              SelectDisplayProps={{ 'data-testid': 'composite-assessment-select' }}
            >
              {assessments.map(a => (
                <MenuItem key={a.assessmentId} value={String(a.assessmentId)}>
                  #{a.assessmentId} {a.name}（{a.status}）
                </MenuItem>
              ))}
            </Select>
          </FormControl>
          {assessments.length === 0 && !compositeError && (
            <Typography variant="caption" sx={{ color: 'text.secondary', mt: 1, display: 'block' }}>
              加载评估作业中…
            </Typography>
          )}
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setCompositeOpen(false)} disabled={compositeLoading} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            variant="contained"
            onClick={handleCompositeGenerate}
            disabled={compositeLoading || !selectedAssessment}
            sx={{ textTransform: 'none' }}
          >
            {compositeLoading ? <CircularProgress size={18} /> : '开始生成'}
          </Button>
        </DialogActions>
      </Dialog>

      {/* Generate Report Wizard：选择真实项目 → 选择格式（2 步） */}
      <Dialog open={dialogOpen} onClose={() => !generating && setDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>生成报告</DialogTitle>
        <DialogContent>
          <Stepper activeStep={activeStep} sx={{ my: 2 }}>
            {steps.map(label => <Step key={label}><StepLabel>{label}</StepLabel></Step>)}
          </Stepper>

          {wizardError && <Alert severity="error" sx={{ mb: 2 }}>{wizardError}</Alert>}

          {activeStep === 0 && (
            projects.length === 0 ? (
              <Typography variant="body2" sx={{ color: 'text.secondary', px: 2 }}>暂无可选项目</Typography>
            ) : (
              <RadioGroup value={selectedProject} onChange={(e) => setSelectedProject(e.target.value)}>
                {projects.map(p => (
                  <FormControlLabel key={p.id} value={String(p.id)} control={<Radio />} label={p.name} />
                ))}
              </RadioGroup>
            )
          )}

          {activeStep === 1 && (
            <FormGroup sx={{ px: 2 }}>
              {['HTML', 'PDF', 'JSON'].map(f => (
                <FormControlLabel
                  key={f}
                  control={<Checkbox checked={formats[f]} disabled={generating} onChange={(e) => setFormats(prev => ({ ...prev, [f]: e.target.checked }))} />}
                  label={f}
                />
              ))}
            </FormGroup>
          )}
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          {activeStep > 0 && <Button onClick={handleBack} disabled={generating} sx={{ textTransform: 'none' }}>上一步</Button>}
          <Box sx={{ flexGrow: 1 }} />
          <Button onClick={() => setDialogOpen(false)} disabled={generating} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            variant="contained"
            onClick={handleNext}
            disabled={
              generating
              || (activeStep === 0 && !selectedProject)
              || (activeStep === 1 && !Object.values(formats).some(Boolean))
            }
            sx={{ textTransform: 'none' }}
          >
            {generating ? <CircularProgress size={18} color="inherit" /> : (activeStep < 1 ? '下一步' : '生成')}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}