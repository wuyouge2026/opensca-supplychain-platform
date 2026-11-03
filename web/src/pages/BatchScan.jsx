import React, { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import CardHeader from '@mui/material/CardHeader'
import Typography from '@mui/material/Typography'
import TextField from '@mui/material/TextField'
import Button from '@mui/material/Button'
import Box from '@mui/material/Box'
import Chip from '@mui/material/Chip'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import IconButton from '@mui/material/IconButton'
import Tooltip from '@mui/material/Tooltip'
import Alert from '@mui/material/Alert'
import AlertTitle from '@mui/material/AlertTitle'
import Divider from '@mui/material/Divider'
import DeleteIcon from '@mui/icons-material/Delete'
import AddCircleIcon from '@mui/icons-material/AddCircle'
import UploadFileIcon from '@mui/icons-material/UploadFile'
import PlayArrowIcon from '@mui/icons-material/PlayArrow'
import FolderOpenIcon from '@mui/icons-material/FolderOpen'
import CheckCircleIcon from '@mui/icons-material/CheckCircle'
import ErrorIcon from '@mui/icons-material/Error'
import PendingIcon from '@mui/icons-material/Pending'
import { severityLabel, severityColor } from '../utils'

const initialProjects = [
  { id: 'p1', path: '/path/to/project/a', name: 'project-a', status: 'pending' },
  { id: 'p2', path: '/path/to/project/b', name: 'project-b', status: 'pending' },
]

export default function BatchScan() {
  const navigate = useNavigate()
  const [projects, setProjects] = useState(initialProjects)
  const [newPath, setNewPath] = useState('')
  const [outputDir, setOutputDir] = useState('./batch_output')
  const [reportFormats, setReportFormats] = useState('html,json')
  const [scanning, setScanning] = useState(false)
  const [batchResult, setBatchResult] = useState(null)

  const handleAddProject = () => {
    if (!newPath.trim()) return
    const id = `p${Date.now()}`
    const name = newPath.trim().split('/').pop() || newPath.trim()
    setProjects(prev => [...prev, { id, path: newPath.trim(), name, status: 'pending' }])
    setNewPath('')
  }

  const handleRemoveProject = (id) => {
    setProjects(prev => prev.filter(p => p.id !== id))
  }

  const handleFileUpload = (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = (evt) => {
      const content = evt.target.result
      const lines = content.split('\n').filter(l => l.trim())
      const newProjects = lines.map((line, i) => {
        const path = line.trim().replace(/["',]/g, '')
        const name = path.split('/').pop() || `project-${i + 1}`
        return { id: `p${Date.now()}-${i}`, path, name, status: 'pending' }
      })
      setProjects(prev => [...prev, ...newProjects])
    }
    reader.readAsText(file)
  }

  const handleStartBatch = () => {
    setScanning(true)
    setProjects(prev => prev.map(p => ({ ...p, status: 'running' })))

    // Simulate batch scan
    setTimeout(() => {
      const completed = projects.map((p, i) => ({
        ...p,
        status: 'completed',
        score: Math.round(50 + Math.random() * 50),
        components: Math.round(20 + Math.random() * 200),
        findings: Math.round(Math.random() * 30),
      }))
      setProjects(completed)
      setScanning(false)
      setBatchResult({
        scan_time: new Date().toISOString(),
        total_projects: completed.length,
        success_count: completed.filter(p => p.score >= 40).length,
        fail_count: completed.filter(p => p.score < 40).length,
        total_components: completed.reduce((s, p) => s + p.components, 0),
        total_findings: completed.reduce((s, p) => s + p.findings, 0),
        average_score: Math.round(completed.reduce((s, p) => s + p.score, 0) / completed.length),
      })
    }, 2000)
  }

  const getLevelFromScore = (score) => {
    if (!score) return 'none'
    if (score >= 90) return 'safe'
    if (score >= 75) return 'low'
    if (score >= 60) return 'medium'
    if (score >= 40) return 'high'
    return 'critical'
  }

  const ProjectStatusIcon = ({ status, score }) => {
    if (status === 'pending') return <PendingIcon sx={{ color: '#9e9e9e', fontSize: 20 }} />
    if (status === 'running') return <Box sx={{ width: 20, height: 20, borderRadius: '50%', border: '2px solid #2563eb', borderTopColor: 'transparent', animation: 'spin 1s linear infinite' }} />
    if (status === 'completed') return <CheckCircleIcon sx={{ color: severityColor[getLevelFromScore(score)] || '#16a34a', fontSize: 20 }} />
    return <ErrorIcon sx={{ color: '#dc2626', fontSize: 20 }} />
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Typography variant="h5" sx={{ fontWeight: 600 }}>
          批量扫描
        </Typography>
        <Button
          variant="outlined"
          size="small"
          onClick={() => navigate('/scan')}
          sx={{ textTransform: 'none' }}
        >
          返回单次扫描
        </Button>
      </Box>

      <Grid container spacing={2}>
        {/* Left: Project List Management */}
        <Grid item xs={12} md={7}>
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader
              title="项目列表"
              titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
              action={
                <Typography variant="body2" sx={{ color: 'text.secondary', alignSelf: 'center' }}>
                  共 {projects.length} 个项目
                </Typography>
              }
            />
            <CardContent sx={{ pt: 0 }}>
              {/* Input row */}
              <Box sx={{ display: 'flex', gap: 1, mb: 2 }}>
                <TextField
                  fullWidth
                  size="small"
                  placeholder="输入项目路径，如 /path/to/project"
                  value={newPath}
                  onChange={e => setNewPath(e.target.value)}
                  onKeyDown={e => e.key === 'Enter' && handleAddProject()}
                />
                <Button
                  variant="outlined"
                  size="small"
                  onClick={handleAddProject}
                  startIcon={<AddCircleIcon />}
                  sx={{ textTransform: 'none', whiteSpace: 'nowrap' }}
                >
                  添加
                </Button>
                <Button
                  variant="outlined"
                  size="small"
                  component="label"
                  startIcon={<UploadFileIcon />}
                  sx={{ textTransform: 'none', whiteSpace: 'nowrap' }}
                >
                  导入文件
                  <input type="file" hidden accept=".txt,.json" onChange={handleFileUpload} />
                </Button>
              </Box>

              {/* Project table */}
              <TableContainer sx={{ maxHeight: 360 }}>
                <Table size="small" stickyHeader>
                  <TableHead>
                    <TableRow>
                      <TableCell sx={{ fontWeight: 600, width: 40 }}>状态</TableCell>
                      <TableCell sx={{ fontWeight: 600 }}>项目名称</TableCell>
                      <TableCell sx={{ fontWeight: 600 }}>项目路径</TableCell>
                      <TableCell sx={{ fontWeight: 600, width: 80 }}>评分</TableCell>
                      <TableCell sx={{ fontWeight: 600, width: 40 }}>操作</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {projects.map((p) => (
                      <TableRow key={p.id}>
                        <TableCell>
                          <ProjectStatusIcon status={p.status} score={p.score} />
                        </TableCell>
                        <TableCell>
                          <Typography variant="body2" sx={{ fontWeight: 500 }}>
                            {p.name}
                          </Typography>
                        </TableCell>
                        <TableCell>
                          <Typography variant="body2" sx={{ color: 'text.secondary', fontSize: 12 }}>
                            {p.path}
                          </Typography>
                        </TableCell>
                        <TableCell>
                          {p.score != null && (
                            <Typography variant="body2" sx={{ fontWeight: 600, color: severityColor[getLevelFromScore(p.score)] }}>
                              {p.score}
                            </Typography>
                          )}
                        </TableCell>
                        <TableCell>
                          <IconButton
                            size="small"
                            onClick={() => handleRemoveProject(p.id)}
                            disabled={scanning}
                          >
                            <DeleteIcon fontSize="small" />
                          </IconButton>
                        </TableCell>
                      </TableRow>
                    ))}
                    {projects.length === 0 && (
                      <TableRow>
                        <TableCell colSpan={5} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                          暂无项目，请添加项目路径或导入文件
                        </TableCell>
                      </TableRow>
                    )}
                  </TableBody>
                </Table>
              </TableContainer>
            </CardContent>
          </Card>

          {/* Output config */}
          <Card sx={{ borderRadius: 2 }}>
            <CardHeader title="输出配置" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <TextField
                fullWidth
                size="small"
                label="输出目录"
                value={outputDir}
                onChange={e => setOutputDir(e.target.value)}
                sx={{ mb: 2 }}
              />
              <TextField
                fullWidth
                size="small"
                label="报告格式（逗号分隔）"
                value={reportFormats}
                onChange={e => setReportFormats(e.target.value)}
                helperText="支持: html, json, pdf"
              />
            </CardContent>
          </Card>
        </Grid>

        {/* Right: Batch Summary */}
        <Grid item xs={12} md={5}>
          {/* Batch Result */}
          {batchResult ? (
            <Card sx={{ borderRadius: 2, mb: 2, border: '1px solid #e0e0e0' }}>
              <CardHeader
                title="批量扫描结果"
                titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
                avatar={<CheckCircleIcon sx={{ color: '#16a34a' }} />}
              />
              <CardContent sx={{ pt: 0 }}>
                <Grid container spacing={2}>
                  <Grid item xs={6}>
                    <Box sx={{ textAlign: 'center', py: 1.5, bgcolor: '#f8fafc', borderRadius: 2 }}>
                      <Typography variant="h4" sx={{ fontWeight: 700, color: '#2563eb' }}>
                        {batchResult.total_projects}
                      </Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>项目总数</Typography>
                    </Box>
                  </Grid>
                  <Grid item xs={6}>
                    <Box sx={{ textAlign: 'center', py: 1.5, bgcolor: '#f8fafc', borderRadius: 2 }}>
                      <Typography variant="h4" sx={{ fontWeight: 700, color: '#16a34a' }}>
                        {batchResult.average_score}
                      </Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>平均评分</Typography>
                    </Box>
                  </Grid>
                  <Grid item xs={6}>
                    <Box sx={{ textAlign: 'center', py: 1.5, bgcolor: '#f8fafc', borderRadius: 2 }}>
                      <Typography variant="h4" sx={{ fontWeight: 700, color: '#f97316' }}>
                        {batchResult.total_components}
                      </Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>组件总数</Typography>
                    </Box>
                  </Grid>
                  <Grid item xs={6}>
                    <Box sx={{ textAlign: 'center', py: 1.5, bgcolor: '#f8fafc', borderRadius: 2 }}>
                      <Typography variant="h4" sx={{ fontWeight: 700, color: '#dc2626' }}>
                        {batchResult.total_findings}
                      </Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>发现总数</Typography>
                    </Box>
                  </Grid>
                </Grid>
                <Box sx={{ display: 'flex', gap: 1, justifyContent: 'center', mt: 2 }}>
                  <Chip icon={<CheckCircleIcon />} label={`成功 ${batchResult.success_count}`} color="success" size="small" />
                  <Chip icon={<ErrorIcon />} label={`失败 ${batchResult.fail_count}`} color="error" size="small" />
                </Box>
                <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', textAlign: 'center', mt: 1 }}>
                  扫描时间: {new Date(batchResult.scan_time).toLocaleString()}
                </Typography>
              </CardContent>
            </Card>
          ) : (
            <Card sx={{ borderRadius: 2, mb: 2, bgcolor: '#f8fafc' }}>
              <CardContent sx={{ textAlign: 'center', py: 6 }}>
                <FolderOpenIcon sx={{ fontSize: 48, color: '#cbd5e1', mb: 2 }} />
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                  等待执行批量扫描...
                </Typography>
                <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                  添加项目后点击「开始批量扫描」
                </Typography>
              </CardContent>
            </Card>
          )}

          {/* Supported formats info */}
          <Card sx={{ borderRadius: 2 }}>
            <CardHeader title="支持的文件格式" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <Alert severity="info" sx={{ mb: 1.5, fontSize: 13 }}>
                <AlertTitle sx={{ fontSize: 13, fontWeight: 600 }}>文本格式</AlertTitle>
                每行一个项目路径
              </Alert>
              <Alert severity="info" sx={{ fontSize: 13 }}>
                <AlertTitle sx={{ fontSize: 13, fontWeight: 600 }}>JSON 格式</AlertTitle>
                ["/path/a", "/path/b"]
              </Alert>
              <Box sx={{ mt: 2, p: 1.5, bgcolor: '#f8fafc', borderRadius: 1, fontFamily: 'monospace', fontSize: 12 }}>
                <Typography variant="caption" sx={{ display: 'block', color: '#64748b', mb: 0.5 }}>
                  输出目录结构示例:
                </Typography>
                batch_results/<br />
                &nbsp;&nbsp;├── project_a/<br />
                &nbsp;&nbsp;│&nbsp;&nbsp;&nbsp;└── report.json<br />
                &nbsp;&nbsp;├── project_b/<br />
                &nbsp;&nbsp;│&nbsp;&nbsp;&nbsp;└── report.json<br />
                &nbsp;&nbsp;└── batch_summary.json
              </Box>
            </CardContent>
          </Card>

          {/* Action button */}
          <Box sx={{ mt: 2 }}>
            <Button
              fullWidth
              variant="contained"
              size="large"
              startIcon={<PlayArrowIcon />}
              onClick={handleStartBatch}
              disabled={scanning || projects.length === 0}
              sx={{ bgcolor: '#2563eb', py: 1.5 }}
            >
              {scanning ? '扫描中...' : '开始批量扫描'}
            </Button>
          </Box>
        </Grid>
      </Grid>

      <style>{`
        @keyframes spin { to { transform: rotate(360deg); } }
      `}</style>
    </Box>
  )
}
