import React from 'react'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import FolderZipIcon from '@mui/icons-material/FolderZip'
import { STATUS_COLORS, formatDateTime } from '../utils'

const mockEvidences = [
  { id: 'EV-001', project: 'spring-boot-app', type: '安全报告', files: ['report.html', 'report.json', 'sbom.json'], size: '2.3 MB', status: 'completed', createdAt: '2026-06-13T14:30:00' },
  { id: 'EV-002', project: 'node-api-service', type: '证据包', files: ['scan_result.json', 'nuclei_output.json'], size: '1.8 MB', status: 'completed', createdAt: '2026-06-13T11:45:00' },
  { id: 'EV-003', project: 'react-frontend', type: 'SBOM 包', files: ['sbom_cyclonedx.json'], size: '456 KB', status: 'pending', createdAt: '2026-06-12T16:10:00' },
  { id: 'EV-004', project: 'python-ml-pipeline', type: '合规证据', files: ['compliance_report.pdf', 'audit_log.json'], size: '3.1 MB', status: 'completed', createdAt: '2026-06-11T10:00:00' },
]

export default function EvidenceCenter() {
  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2.5 }}>
        <Typography variant="h4" sx={{ fontWeight: 600 }}>证据中心</Typography>
        <Button variant="contained" startIcon={<FileDownloadIcon />} sx={{ textTransform: 'none', borderRadius: 6 }}>导出证据包</Button>
      </Box>
      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>编号</TableCell>
                <TableCell>项目</TableCell>
                <TableCell>类型</TableCell>
                <TableCell>文件列表</TableCell>
                <TableCell>大小</TableCell>
                <TableCell>状态</TableCell>
                <TableCell>创建时间</TableCell>
                <TableCell align="center">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {mockEvidences.map((e) => {
                const sc = STATUS_COLORS[e.status] || {}
                return (
                  <TableRow key={e.id} hover>
                    <TableCell><Typography variant="body2" sx={{ fontWeight: 500, color: '#1677FF' }}>{e.id}</Typography></TableCell>
                    <TableCell>{e.project}</TableCell>
                    <TableCell><Chip icon={<FolderZipIcon sx={{ fontSize: 14 }} />} label={e.type} size="small" variant="outlined" sx={{ fontSize: 11 }} /></TableCell>
                    <TableCell><Typography variant="caption">{e.files.join(', ')}</Typography></TableCell>
                    <TableCell>{e.size}</TableCell>
                    <TableCell><Chip label={sc.label || e.status} size="small" sx={{ bgcolor: sc.bg, color: sc.text, fontSize: 11 }} /></TableCell>
                    <TableCell><Typography variant="caption">{formatDateTime(e.createdAt)}</Typography></TableCell>
                    <TableCell align="center">
                      <Button size="small" variant="outlined" startIcon={<FileDownloadIcon sx={{ fontSize: 14 }} />} sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}>下载</Button>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
    </Box>
  )
}
