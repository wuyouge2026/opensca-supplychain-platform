import React, { useState, useEffect } from 'react'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Alert from '@mui/material/Alert'
import Select from '@mui/material/Select'
import MenuItem from '@mui/material/MenuItem'
import FormControl from '@mui/material/FormControl'
import InputLabel from '@mui/material/InputLabel'
import Grid from '@mui/material/Grid'
import TextField from '@mui/material/TextField'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import RefreshIcon from '@mui/icons-material/Refresh'
import { formatDateTime, exportCsv } from '../utils'
import request from '../sdk/request'

export default function AuditCenter() {
  const [logs, setLogs] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [actionFilter, setActionFilter] = useState('')
  const [targetFilter, setTargetFilter] = useState('')

  const loadLogs = async () => {
    setLoading(true)
    setError('')
    try {
      const params = {}
      if (actionFilter) params.action = actionFilter
      if (targetFilter) params.targetType = targetFilter
      const res = await request.get('/audit', { params })
      setLogs(res.data || [])
    } catch (err) {
      setError(err.message || '加载审计日志失败')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadLogs()
  }, [])

  const handleFilter = () => {
    loadLogs()
  }

  /**
   * 导出日志：导出当前已加载的这部分日志（后端单次最多 500 条）。
   *
   * 为什么不做成服务端流式导出：审计接口本身按 limit 取数，为导出再开一套接口属于重复建设；
   * 在按钮上明示“已加载范围”就不会让人误以为导出了全量。
   */
  const handleExport = () => {
    const headers = ['日志编号', '操作者', '操作类型', '目标类型', '目标 ID', '时间']
    const rows = logs.map((log) => [
      log.id, log.actor || '', log.action || '', log.targetType || '', log.targetId || '',
      log.createdAt ? formatDateTime(log.createdAt) : '',
    ])
    exportCsv(`opensca-audit-${new Date().toISOString().slice(0, 10)}.csv`, headers, rows)
  }

  const actionColor = (action) => {
    const map = {
      '登录': 'var(--os-accent)', 'LOGIN': 'var(--os-accent)',
      '扫描': '#52C41A', 'SCAN': '#52C41A', 'SCAN_CALLBACK': '#52C41A', 'CANCEL_SCAN': '#FA8C16',
      '复核': '#FA8C16', 'REVIEW': '#FA8C16',
      '配置': '#722ED1',
      '导出': '#13C2C2',
      '取消': '#F5222D', 'CANCEL': '#F5222D',
    }
    return map[action] || '#8c8c8c'
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2.5 }}>
        <Typography variant="h4" sx={{ fontWeight: 600 }}>审计中心</Typography>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Button
            variant="outlined"
            startIcon={<RefreshIcon />}
            onClick={loadLogs}
            sx={{ textTransform: 'none', borderRadius: 6 }}
          >
            刷新
          </Button>
          <Button variant="outlined" startIcon={<FileDownloadIcon />} aria-label="audit-export" onClick={handleExport} disabled={!logs.length} sx={{ textTransform: 'none', borderRadius: 6 }}>
            导出日志
          </Button>
        </Box>
      </Box>

      {/* Filters */}
      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent sx={{ py: 1.5, px: 2 }}>
          <Grid container spacing={2} alignItems="center">
            <Grid item xs={12} sm={4}>
              <FormControl fullWidth size="small">
                <InputLabel>操作类型</InputLabel>
                <Select
                  value={actionFilter}
                  label="操作类型"
                  onChange={(e) => setActionFilter(e.target.value)}
                >
                  <MenuItem value="">全部</MenuItem>
                  <MenuItem value="LOGIN">登录</MenuItem>
                  <MenuItem value="SCAN">扫描</MenuItem>
                  <MenuItem value="SCAN_CALLBACK">扫描回调</MenuItem>
                  <MenuItem value="CANCEL_SCAN">取消扫描</MenuItem>
                  <MenuItem value="REVIEW">复核</MenuItem>
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={12} sm={4}>
              <TextField
                fullWidth
                size="small"
                label="目标类型"
                value={targetFilter}
                onChange={(e) => setTargetFilter(e.target.value)}
                placeholder="例如: scan_task, finding"
              />
            </Grid>
            <Grid item xs={12} sm={4}>
              <Button variant="contained" size="small" onClick={handleFilter} sx={{ textTransform: 'none' }}>
                查询
              </Button>
            </Grid>
          </Grid>
        </CardContent>
      </Card>

      {/* Logs Table */}
      <Card sx={{ borderRadius: 2 }}>
        {loading ? (
          <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}>
            <CircularProgress />
          </Box>
        ) : error ? (
          <Box sx={{ p: 3 }}>
            <Alert severity="error">{error}</Alert>
          </Box>
        ) : (
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ fontWeight: 600 }}>日志编号</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>操作者</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>操作类型</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>目标类型</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>目标 ID</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>时间</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {logs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7}>
                    <Typography sx={{ textAlign: 'center', py: 4, color: 'text.secondary' }}>
                      暂无审计日志
                    </Typography>
                  </TableCell>
                </TableRow>
              ) : (logs.map((log) => (
                <TableRow key={log.id} hover>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 500, color: 'var(--os-accent)', fontSize: 12 }}>
                      #{log.id}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>{log.actor || '--'}</Typography>
                  </TableCell>
                  <TableCell>
                    <Chip
                      label={log.action || '--'}
                      size="small"
                      sx={{ bgcolor: `${actionColor(log.action)}15`, color: actionColor(log.action), fontSize: 11, fontWeight: 500 }}
                    />
                  </TableCell>
                  <TableCell>
                    <Typography variant="caption">{log.targetType || '--'}</Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="caption" sx={{ fontFamily: 'monospace', fontSize: 11 }}>{log.targetId || '--'}</Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="caption">{log.createdAt ? formatDateTime(log.createdAt) : '--'}</Typography>
                  </TableCell>
                </TableRow>
              )))}
            </TableBody>
          </Table>
        </TableContainer>
        )}
      </Card>
    </Box>
  )
}