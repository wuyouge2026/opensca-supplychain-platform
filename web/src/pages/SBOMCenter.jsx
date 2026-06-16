import React, { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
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
import CircularProgress from '@mui/material/CircularProgress'
import VisibilityIcon from '@mui/icons-material/Visibility'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import { fetchSbomProjects } from '../api/client'
import { severityLabel, severityColor } from '../utils'

export default function SBOMCenter() {
  const navigate = useNavigate()
  const [sboms, setSboms] = useState([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    fetchSbomProjects().then(data => {
      if (data) setSboms(data)
    }).finally(() => setLoading(false))
  }, [])

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Typography variant="h5" sx={{ fontWeight: 600 }}>SBOM 中心</Typography>
        <Button variant="contained" startIcon={<FileDownloadIcon />} sx={{ textTransform: 'none' }}>
          生成 SBOM
        </Button>
      </Box>

      {loading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}>
          <CircularProgress />
        </Box>
      ) : (
      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ fontWeight: 600 }}>项目名称</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>SBOM 版本</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>生成时间</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>组件数量</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>风险等级</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {sboms.map((sbom, i) => (
                <TableRow key={sbom.id || i} sx={{ '&:hover': { bgcolor: '#f8fafc' } }}>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>{sbom.project}</Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontSize: 13 }}>{sbom.version}</Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontSize: 13 }}>{sbom.generated}</Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 500, color: '#2563eb' }}>{sbom.components}</Typography>
                  </TableCell>
                  <TableCell>
                    <Chip
                      label={severityLabel[sbom.level]}
                      size="small"
                      sx={{ bgcolor: severityColor[sbom.level], color: '#fff', fontSize: 11, fontWeight: 500 }}
                    />
                  </TableCell>
                  <TableCell>
                    <Box sx={{ display: 'flex', gap: 0.5 }}>
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<VisibilityIcon />}
                        sx={{ textTransform: 'none', fontSize: 12 }}
                        onClick={() => navigate(`/sbom/${sbom.id}`)}
                      >
                        查看
                      </Button>
                      <Button
                        size="small"
                        variant="text"
                        startIcon={<FileDownloadIcon />}
                        sx={{ textTransform: 'none', fontSize: 12 }}
                        onClick={() => {
                          const token = localStorage.getItem('token')
                          const url = `/api/sbom/${sbom.id}/download`
                          const a = document.createElement('a')
                          a.href = token ? `${url}?token=${encodeURIComponent(token)}` : url
                          a.download = `sbom-${sbom.id}.${sbom.format || 'json'}`
                          a.click()
                        }}
                      >
                        下载
                      </Button>
                    </Box>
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
