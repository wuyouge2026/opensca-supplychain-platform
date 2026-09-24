import React, { useState, useEffect } from 'react'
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
import Switch from '@mui/material/Switch'
import CircularProgress from '@mui/material/CircularProgress'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import AddIcon from '@mui/icons-material/Add'
import VisibilityIcon from '@mui/icons-material/Visibility'
import { useNavigate } from 'react-router-dom'
import { fetchReports, getReportDownloadUrl, downloadWithAuth } from '../api/client'
import { formatDateTime } from '../utils'

const steps = ['选择项目', '选择格式', '配置选项']

export default function ReportCenter() {
  const navigate = useNavigate()
  const [reports, setReports] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    fetchReports().then(data => {
      if (data) setReports(data)
    }).catch(err => setError(err.message || '加载报告失败')).finally(() => setLoading(false))
  }, [])
  const [dialogOpen, setDialogOpen] = useState(false)
  const [activeStep, setActiveStep] = useState(0)
  const [selectedProject, setSelectedProject] = useState('')
  const [formats, setFormats] = useState({ HTML: false, PDF: false, JSON: false })
  const [includeSbom, setIncludeSbom] = useState(true)
  const [includeSast, setIncludeSast] = useState(false)
  const [includeAi, setIncludeAi] = useState(false)

  const handleNext = () => {
    if (activeStep < 2) setActiveStep(prev => prev + 1)
    else handleGenerate()
  }
  const handleBack = () => setActiveStep(prev => prev - 1)

  const handleGenerate = () => {
    const formatKeys = Object.entries(formats).filter(([, v]) => v).map(([k]) => k).join(', ')
    setReports(prev => [{
      name: `${selectedProject} 安全报告`,
      generated: new Date().toISOString().replace('T', ' ').slice(0, 16),
      format: formatKeys || 'HTML',
      status: '生成中',
    }, ...prev])
    setDialogOpen(false)
    setActiveStep(0)
    setSelectedProject('')
    setFormats({ HTML: false, PDF: false, JSON: false })
    setIncludeSbom(true)
    setIncludeSast(false)
    setIncludeAi(false)
  }

  const statusColor = (status) => {
    if (status === '已完成' || status === 'ready') return { bg: 'rgba(51, 153, 0, 0.10)', color: '#339900' }
    if (status === '生成中') return { bg: 'rgba(45, 107, 230, 0.08)', color: '#2D6BE6' }
    return { bg: '#F2F2F2', color: '#999999' }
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
        <Button variant="contained" startIcon={<AddIcon />} onClick={() => setDialogOpen(true)} sx={{ textTransform: 'none' }}>
          生成报告
        </Button>
      </Box>

      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ fontWeight: 600 }}>报告名称</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>生成时间</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>格式</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>状态</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {loading && (
                <TableRow>
                  <TableCell colSpan={5} align="center" sx={{ py: 5 }}>
                    <CircularProgress size={28} />
                  </TableCell>
                </TableRow>
              )}
              {!loading && reports.length === 0 && (
                <TableRow>
                  <TableCell colSpan={5} align="center" sx={{ py: 5, color: error ? 'error.main' : 'text.secondary' }}>{error || '暂无报告'}</TableCell>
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

      {/* Generate Report Wizard */}
      <Dialog open={dialogOpen} onClose={() => setDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>生成报告</DialogTitle>
        <DialogContent>
          <Stepper activeStep={activeStep} sx={{ my: 2 }}>
            {steps.map(label => <Step key={label}><StepLabel>{label}</StepLabel></Step>)}
          </Stepper>

          {activeStep === 0 && (
            <RadioGroup value={selectedProject} onChange={(e) => setSelectedProject(e.target.value)}>
              {['spring-boot-app', 'react-frontend', 'node-api-service', 'python-ml-pipeline', 'go-micro-service'].map(p => (
                <FormControlLabel key={p} value={p} control={<Radio />} label={p} />
              ))}
            </RadioGroup>
          )}

          {activeStep === 1 && (
            <FormGroup sx={{ px: 2 }}>
              {['HTML', 'PDF', 'JSON'].map(f => (
                <FormControlLabel
                  key={f}
                  control={<Checkbox checked={formats[f]} onChange={(e) => setFormats(prev => ({ ...prev, [f]: e.target.checked }))} />}
                  label={f}
                />
              ))}
            </FormGroup>
          )}

          {activeStep === 2 && (
            <Box sx={{ px: 2 }}>
              <FormControlLabel control={<Switch checked={includeSbom} onChange={(e) => setIncludeSbom(e.target.checked)} />} label="包含 SBOM" sx={{ display: 'flex', mb: 1 }} />
              <FormControlLabel control={<Switch checked={includeSast} onChange={(e) => setIncludeSast(e.target.checked)} />} label="包含 SAST 分析" sx={{ display: 'flex', mb: 1 }} />
              <FormControlLabel control={<Switch checked={includeAi} onChange={(e) => setIncludeAi(e.target.checked)} />} label="包含 AI 分析" sx={{ display: 'flex' }} />
            </Box>
          )}
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          {activeStep > 0 && <Button onClick={handleBack} sx={{ textTransform: 'none' }}>上一步</Button>}
          <Box sx={{ flexGrow: 1 }} />
          <Button onClick={() => setDialogOpen(false)} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            variant="contained"
            onClick={handleNext}
            disabled={activeStep === 0 && !selectedProject || activeStep === 1 && !Object.values(formats).some(Boolean)}
            sx={{ textTransform: 'none' }}
          >
            {activeStep < 2 ? '下一步' : '生成'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}