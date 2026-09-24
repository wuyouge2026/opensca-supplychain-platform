import React, { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import TextField from '@mui/material/TextField'
import Chip from '@mui/material/Chip'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import LinearProgress from '@mui/material/LinearProgress'
import Card from '@mui/material/Card'
import Button from '@mui/material/Button'
import Alert from '@mui/material/Alert'
import InputAdornment from '@mui/material/InputAdornment'
import IconButton from '@mui/material/IconButton'
import Tooltip from '@mui/material/Tooltip'
import SearchIcon from '@mui/icons-material/Search'
import RefreshIcon from '@mui/icons-material/Refresh'
import VisibilityIcon from '@mui/icons-material/Visibility'
import BarChartIcon from '@mui/icons-material/BarChart'
import CancelIcon from '@mui/icons-material/Cancel'
import AddIcon from '@mui/icons-material/Add'
import { formatDateTime } from '../utils'
import { fetchScanTasks, cancelScan } from '../api/client'

/** 任务状态展示口径：与后端 scan_task.status 对齐。 */
export const STATUS_META = {
  CREATED: { label: '已创建', color: '#999999', bg: '#F2F2F2' },
  QUEUED: { label: '排队中', color: '#2D6BE6', bg: 'rgba(45, 107, 230, 0.10)' },
  RUNNING: { label: '扫描中', color: '#FF8000', bg: 'rgba(255, 128, 0, 0.10)' },
  COMPLETED: { label: '已完成', color: '#339900', bg: 'rgba(51, 153, 0, 0.10)' },
  FAILED: { label: '失败', color: '#FF3333', bg: 'rgba(255, 51, 51, 0.10)' },
  CANCELLED: { label: '已取消', color: '#999999', bg: '#F2F2F2' },
}

const FILTERS = [
  { key: 'all', label: '全部' },
  { key: 'RUNNING', label: '进行中' },
  { key: 'COMPLETED', label: '已完成' },
  { key: 'FAILED', label: '失败' },
]

/** 「进行中」覆盖排队/运行中/已创建三种未结束状态。 */
export function matchStatusFilter(status, filter) {
  if (filter === 'all') return true
  if (filter === 'RUNNING') return ['CREATED', 'QUEUED', 'RUNNING'].includes(status)
  return status === filter
}

/** 是否允许取消：只有未结束的任务可以取消（与后端 cancelTask 的校验一致）。 */
export function canCancel(status) {
  return ['CREATED', 'QUEUED', 'RUNNING'].includes(status)
}

/**
 * 扫描历史（扫描任务列表）。
 *
 * 这页原本是写死 10 条 mock 记录、删除按钮只改本地数组的假页面，且没有接入路由，
 * 导致「仪表板 → 查看全部」只能落到新建扫描表单。现在接 /api/scans 真实任务：
 * 支持按项目名搜索、按状态筛选、查看详情/结果、取消未结束任务。
 */
export default function History() {
  const navigate = useNavigate()
  const [tasks, setTasks] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('all')

  const loadTasks = useCallback(async () => {
    setLoading(true)
    try {
      const data = await fetchScanTasks()
      setTasks(data || [])
      setError('')
    } catch (err) {
      setError(err.message || '扫描任务加载失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { loadTasks() }, [loadTasks])

  const filtered = useMemo(() => tasks.filter((task) => {
    const name = String(task.projectName || '')
    const keyword = search.trim().toLowerCase()
    if (keyword && !name.toLowerCase().includes(keyword)) return false
    return matchStatusFilter(task.status, filter)
  }), [tasks, search, filter])

  const handleCancel = async (task, event) => {
    event.stopPropagation()
    if (!window.confirm(`取消扫描任务 #${task.id}（${task.projectName || '未命名'}）？`)) return
    setError('')
    try {
      await cancelScan(task.id)
      setNotice(`任务 #${task.id} 已取消`)
      await loadTasks()
    } catch (err) {
      setError(err.message || '取消失败')
    }
  }

  const summaryOf = (task) => task.summary || {}

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2.5, flexWrap: 'wrap', gap: 1 }}>
        <Typography variant="h5" sx={{ fontWeight: 600 }}>扫描历史</Typography>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Button variant="outlined" startIcon={<RefreshIcon />} aria-label="scan-history-refresh" onClick={loadTasks} sx={{ textTransform: 'none', borderRadius: 6 }}>
            刷新
          </Button>
          <Button variant="contained" startIcon={<AddIcon />} onClick={() => navigate('/scans')} sx={{ textTransform: 'none', borderRadius: 6 }}>
            新建扫描
          </Button>
        </Box>
      </Box>

      {notice && <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>}
      {error && <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError('')}>{error}</Alert>}

      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2, flexWrap: 'wrap', gap: 1 }}>
        <TextField
          size="small"
          placeholder="按项目名称搜索"
          inputProps={{ 'aria-label': 'scan-history-search' }}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          sx={{ maxWidth: 360 }}
          InputProps={{ startAdornment: (<InputAdornment position="start"><SearchIcon sx={{ color: '#999999' }} /></InputAdornment>) }}
        />
        <Typography variant="body2" sx={{ color: 'text.secondary' }}>共 {filtered.length} 条任务</Typography>
      </Box>

      <Box sx={{ display: 'flex', gap: 1, mb: 2, flexWrap: 'wrap' }}>
        {FILTERS.map((opt) => (
          <Chip
            key={opt.key}
            label={opt.label}
            onClick={() => setFilter(opt.key)}
            variant={filter === opt.key ? 'filled' : 'outlined'}
            sx={{ fontWeight: 500 }}
          />
        ))}
      </Box>

      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ fontWeight: 600 }}>任务</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>项目</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>状态</TableCell>
                <TableCell sx={{ fontWeight: 600, width: 140 }}>进度</TableCell>
                <TableCell align="center" sx={{ fontWeight: 600 }}>发现数</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>创建时间</TableCell>
                <TableCell align="center" sx={{ fontWeight: 600, width: 170 }}>操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {loading && (
                <TableRow>
                  <TableCell colSpan={7} align="center" sx={{ py: 5 }}>加载中…</TableCell>
                </TableRow>
              )}
              {!loading && filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={7} align="center" sx={{ py: 6, color: 'text.secondary' }}>
                    <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 1 }}>
                      <SearchIcon sx={{ fontSize: 40, color: '#CCCCCC' }} />
                      <Typography variant="body2">暂无匹配的扫描任务</Typography>
                      <Button size="small" variant="outlined" onClick={() => navigate('/scans')} sx={{ textTransform: 'none' }}>
                        新建扫描
                      </Button>
                    </Box>
                  </TableCell>
                </TableRow>
              )}
              {!loading && filtered.map((task) => {
                const meta = STATUS_META[task.status] || { label: task.status, color: '#999999', bg: '#F2F2F2' }
                const summary = summaryOf(task)
                return (
                  <TableRow
                    key={task.id}
                    hover
                    sx={{ cursor: 'pointer' }}
                    onClick={() => navigate(`/scans/${task.id}`)}
                  >
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>#{task.id}</Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{task.businessTaskId}</Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2">{task.projectName || '--'}</Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{task.sourceObjectName || ''}</Typography>
                    </TableCell>
                    <TableCell>
                      <Chip label={meta.label} size="small" sx={{ bgcolor: meta.bg, color: meta.color, fontSize: 11, fontWeight: 500 }} />
                    </TableCell>
                    <TableCell>
                      <LinearProgress
                        variant="determinate"
                        value={Number(task.progress) || 0}
                        sx={{ height: 6, borderRadius: 3, mb: 0.5 }}
                      />
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{Number(task.progress) || 0}%</Typography>
                    </TableCell>
                    <TableCell align="center">
                      <Typography variant="body2" sx={{ fontWeight: 600, color: (summary.total_findings || 0) > 0 ? '#FF3333' : 'inherit' }}>
                        {summary.total_findings ?? 0}
                      </Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>组件 {summary.total_components ?? 0}</Typography>
                    </TableCell>
                    <TableCell><Typography variant="caption">{formatDateTime(task.createdAt)}</Typography></TableCell>
                    <TableCell align="center">
                      <Tooltip title="任务详情">
                        <IconButton size="small" aria-label={`scan-task-detail-${task.id}`} onClick={(e) => { e.stopPropagation(); navigate(`/scans/${task.id}`) }} sx={{ color: '#2D6BE6' }}>
                          <VisibilityIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                      <Tooltip title="扫描结果">
                        <IconButton size="small" aria-label={`scan-task-result-${task.id}`} onClick={(e) => { e.stopPropagation(); navigate(`/scans/${task.id}/result`) }}>
                          <BarChartIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                      {canCancel(task.status) && (
                        <Tooltip title="取消任务">
                          <IconButton size="small" aria-label={`scan-task-cancel-${task.id}`} onClick={(e) => handleCancel(task, e)} sx={{ color: '#FF3333' }}>
                            <CancelIcon fontSize="small" />
                          </IconButton>
                        </Tooltip>
                      )}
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