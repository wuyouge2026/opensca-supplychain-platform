import React, { useEffect, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Typography from '@mui/material/Typography'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import { formatDateTime } from '../utils'
import request from '../sdk/request'

export default function SBOMDetail() {
  const { projectName: sbomId } = useParams()
  const navigate = useNavigate()
  const [sbom, setSbom] = useState(null)
  const [components, setComponents] = useState([])
  const [statistics, setStatistics] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let mounted = true
    setLoading(true)
    Promise.all([
      request.get(`/sbom/${sbomId}`),
      request.get(`/sbom/${sbomId}/components`).catch(() => ({ data: [] })),
      request.get(`/sbom/${sbomId}/statistics`).catch(() => ({ data: null })),
    ])
      .then(([sbomRes, componentsRes, statisticsRes]) => {
        if (!mounted) return
        setSbom(sbomRes.data)
        setComponents(Array.isArray(componentsRes.data) ? componentsRes.data : [])
        setStatistics(statisticsRes.data)
      })
      .catch(err => {
        if (mounted) setError(err.message || '加载 SBOM 失败')
      })
      .finally(() => {
        if (mounted) setLoading(false)
      })
    return () => { mounted = false }
  }, [sbomId])

  const handleDownload = () => {
    if (!sbom) return
    const token = localStorage.getItem('token')
    const url = `/api/sbom/${sbom.id}/download`
    const a = document.createElement('a')
    a.href = token ? `${url}?token=${encodeURIComponent(token)}` : url
    a.download = `sbom-${sbom.id}.${sbom.format || 'json'}`
    a.click()
  }

  if (loading) {
    return <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}><CircularProgress /></Box>
  }
  if (error) {
    return <Box sx={{ p: 3 }}><Alert severity="error">{error}</Alert></Box>
  }
  if (!sbom) {
    return <Box sx={{ p: 3 }}><Alert severity="warning">SBOM 记录不存在</Alert></Box>
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3, gap: 2 }}>
        <Box>
          <Typography variant="h5" sx={{ fontWeight: 600 }}>SBOM 详情</Typography>
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            {sbom.project || '未关联项目'} | #{sbom.id} | {sbom.createdAt ? formatDateTime(sbom.createdAt) : '--'}
          </Typography>
        </Box>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/sbom')} sx={{ textTransform: 'none' }}>
            返回
          </Button>
          <Button variant="contained" startIcon={<FileDownloadIcon />} onClick={handleDownload} sx={{ textTransform: 'none' }}>
            下载
          </Button>
        </Box>
      </Box>

      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: 'repeat(4, 1fr)' }, gap: 2 }}>
          <SummaryItem label="格式" value={sbom.format || 'cyclonedx'} />
          <SummaryItem label="组件数量" value={statistics?.components ?? sbom.components ?? 0} />
          <SummaryItem label="漏洞数量" value={statistics?.vulnerabilities ?? 0} />
          <Box>
            <Typography variant="caption" color="text.secondary">对象路径</Typography>
            <Typography variant="body2" sx={{ fontFamily: 'monospace', fontSize: 12, wordBreak: 'break-all' }}>
              {sbom.objectKey || '--'}
            </Typography>
          </Box>
        </CardContent>
      </Card>

      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ fontWeight: 600 }}>组件名称</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>版本</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>类型</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>许可证</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>PURL</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {components.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                    暂无组件明细
                  </TableCell>
                </TableRow>
              ) : components.map((component, index) => (
                <TableRow key={component.purl || `${component.name || 'component'}-${index}`} hover>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>{component.name || '--'}</Typography>
                  </TableCell>
                  <TableCell>{component.version || '--'}</TableCell>
                  <TableCell>
                    <Chip label={component.type || component.ecosystem || 'library'} size="small" variant="outlined" />
                  </TableCell>
                  <TableCell>{licenseLabel(component)}</TableCell>
                  <TableCell>
                    <Typography variant="caption" sx={{ fontFamily: 'monospace', wordBreak: 'break-all' }}>
                      {component.purl || '--'}
                    </Typography>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
    </Box>
  )
}

function SummaryItem({ label, value }) {
  return (
    <Box>
      <Typography variant="caption" color="text.secondary">{label}</Typography>
      <Typography variant="body2" sx={{ fontWeight: 600 }}>{value}</Typography>
    </Box>
  )
}

function licenseLabel(component) {
  if (component.license) return component.license
  if (!Array.isArray(component.licenses)) return '--'
  return component.licenses
    .map(item => item?.license?.id || item?.license?.name || item?.expression || item)
    .filter(Boolean)
    .join(', ') || '--'
}
