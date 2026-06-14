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
import { formatDateTime } from '../utils'

const mockLogs = [
  { id: 'LOG-001', user: 'admin', action: '扫描', target: 'spring-boot-app', detail: '提交扫描任务', ip: '192.168.1.100', createdAt: '2026-06-13T14:30:00' },
  { id: 'LOG-002', user: 'admin', action: '登录', target: '系统', detail: '用户登录', ip: '192.168.1.100', createdAt: '2026-06-13T14:25:00' },
  { id: 'LOG-003', user: 'admin', action: '复核', target: 'CVE-2024-1234', detail: '标记风险为待处理', ip: '192.168.1.100', createdAt: '2026-06-13T14:20:00' },
  { id: 'LOG-004', user: 'admin', action: '配置', target: '策略', detail: '更新评分权重', ip: '192.168.1.100', createdAt: '2026-06-13T13:00:00' },
  { id: 'LOG-005', user: 'admin', action: '导出', target: '报告', detail: '下载 Spring Boot 安全报告', ip: '192.168.1.100', createdAt: '2026-06-13T12:30:00' },
  { id: 'LOG-006', user: 'user', action: '扫描', target: 'react-frontend', detail: '提交扫描任务', ip: '192.168.1.101', createdAt: '2026-06-13T11:45:00' },
]

export default function AuditCenter() {
  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2.5 }}>
        <Typography variant="h4" sx={{ fontWeight: 600 }}>审计中心</Typography>
        <Button variant="outlined" startIcon={<FileDownloadIcon />} sx={{ textTransform: 'none', borderRadius: 6 }}>导出日志</Button>
      </Box>
      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>日志编号</TableCell>
                <TableCell>用户</TableCell>
                <TableCell>操作类型</TableCell>
                <TableCell>目标</TableCell>
                <TableCell>详情</TableCell>
                <TableCell>IP 地址</TableCell>
                <TableCell>时间</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {mockLogs.map((log) => (
                <TableRow key={log.id} hover>
                  <TableCell><Typography variant="body2" sx={{ fontWeight: 500, color: '#1677FF', fontSize: 12 }}>{log.id}</Typography></TableCell>
                  <TableCell><Typography variant="body2" sx={{ fontWeight: 500 }}>{log.user}</Typography></TableCell>
                  <TableCell><Chip label={log.action} size="small" sx={{ bgcolor: '#e6f7ff', color: '#1677FF', fontSize: 11 }} /></TableCell>
                  <TableCell>{log.target}</TableCell>
                  <TableCell><Typography variant="caption">{log.detail}</Typography></TableCell>
                  <TableCell><Typography variant="caption">{log.ip}</Typography></TableCell>
                  <TableCell><Typography variant="caption">{formatDateTime(log.createdAt)}</Typography></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
    </Box>
  )
}
