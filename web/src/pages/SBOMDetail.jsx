import React, { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Typography from '@mui/material/Typography'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Alert from '@mui/material/Alert'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { formatDateTime } from '../utils'
import request from '../sdk/request'

export default function SBOMDetail() {
  const { projectName } = useParams()
  const [sbomList, setSbomList] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let mounted = true
    setLoading(true)
    request.get('/sbom', { params: { projectId: isNaN(projectName) ? undefined : projectName } })
      .then(res => {
        if (mounted) {
          const data = Array.isArray(res.data) ? res.data : []
          setSbomList(data)
        }
      })
      .catch(err => { if (mounted) setError(err.message || '加载 SBOM 失败') })
      .finally(() => { if (mounted) setLoading(false) })
    return () => { mounted = false }
  }, [projectName])

  const handleDownload = (sbom) => {
    const token = localStorage.getItem('token')
    const url = `/api/sbom/${sbom.id}/download`
    const a = document.createElement('a')
    a.href = token ? `${url}?token=${encodeURIComponent(token)}` : url
    a.download = `sbom-${sbom.id}.${sbom.format || 'json'}`
    a.click()
  }

  if (loading) return <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}><CircularProgress /></Box>
  if (error) return <Box sx={{ p: 3 }}><Alert severity="error">{error}</Alert></Box>

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box>
          <Typography variant="h5" sx={{ fontWeight: 600 }}>SBOM 详情</Typography>
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            项目: {projectName || '全部'} | 共 {sbomList.length} 条记录
          </Typography>
        </Box>
      </Box>

      {sbomList.length === 0 ? (
        <Card sx={{ borderRadius: 2 }}>
          <CardContent>
            <Typography sx={{ textAlign: 'center', py: 4, color: 'text.secondary' }}>
              暂无 SBOM 记录
            </Typography>
          </CardContent>
        </Card>
      ) : (
        <Card sx={{ borderRadius: 2 }}>
          <TableContainer>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell sx={{ fontWeight: 600 }}>#</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>格式</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>对象路径</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>创建时间</TableCell>
                  <TableCell sx={{ fontWeight: 600 }} align="center">操作</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {sbomList.map((sbom) => (
                  <TableRow key={sbom.id} hover>
                    <TableCell>
                      <Typography variant="caption" sx={{ fontFamily: 'monospace', fontSize: 11 }}>
                        #{sbom.id}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Chip label={sbom.format || 'cyclonedx'} size="small"
                        sx={{ bgcolor: '#e6f7ff', color: '#1677FF', fontSize: 11 }} />
                    </TableCell>
                    <TableCell>
                      <Typography variant="caption" sx={{ fontFamily: 'monospace', fontSize: 11, wordBreak: 'break-all' }}>
                        {sbom.objectKey || '--'}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="caption">
                        {sbom.createdAt ? formatDateTime(sbom.createdAt) : '--'}
                      </Typography>
                    </TableCell>
                    <TableCell align="center">
                      <Button size="small" startIcon={<FileDownloadIcon />}
                        onClick={() => handleDownload(sbom)}
                        sx={{ textTransform: 'none', fontSize: 12 }}>
                        下载
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </Card>
      )}
    </Box>
  )
}
