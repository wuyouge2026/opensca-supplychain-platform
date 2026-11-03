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
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { formatDateTime } from '../utils'
import request from '../sdk/request'

function TabPanel({ children, value, index }) {
  return value === index ? <Box sx={{ py: 2 }}>{children}</Box> : null
}

export default function ProjectDetail() {
  const { projectId } = useParams()
  const navigate = useNavigate()
  const [tab, setTab] = React.useState(0)
  const [project, setProject] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let mounted = true
    setLoading(true)
    request.get('/projects/' + projectId)
      .then(res => { if (mounted) setProject(res.data) })
      .catch(err => { if (mounted) setError(err.message || '加载项目失败') })
      .finally(() => { if (mounted) setLoading(false) })
    return () => { mounted = false }
  }, [projectId])

  if (loading) return <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}><CircularProgress /></Box>
  if (error) return <Box sx={{ p: 3 }}><Alert severity="error">{error}</Alert></Box>
  if (!project) return null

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
