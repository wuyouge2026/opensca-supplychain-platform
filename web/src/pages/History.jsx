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
import { PageHeader } from '../components/ui'
import { useT } from '../lib/i18n'

/** 任务状态展示口径：与后端 scan_task.status 对齐。 */
export const STATUS_META = {
  CREATED: { label: '已创建', color: '#8C8C8C', bg: '#F5F5F5' },
  QUEUED: { label: '排队中', color: 'var(--os-accent)', bg: '#E6F7FF' },
  RUNNING: { label: '扫描中', color: '#FA8C16', bg: '#FFF7E6' },
  COMPLETED: { label: '已完成', color: '#52C41A', bg: '#F6FFED' },
  FAILED: { label: '失败', color: '#F5222D', bg: '#FFF1F0' },
  CANCELLED: { label: '已取消', color: '#8C8C8C', bg: '#F5F5F5' },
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
/** 每页条数：与后端 limit 对齐，够一屏且不至于让首屏过大。 */
const PAGE_SIZE = 50

export default function History() {
  const navigate = useNavigate()
  // 阶段 C 示范点：页面文案走 useT()；词条在 i18n/zh-CN.json 与 en-US.json，
  // 缺失键自动回落中文（三级回退见 lib/i18n.jsx）。
  const t = useT()
  const [tasks, setTasks] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('all')
  const [hasMore, setHasMore] = useState(false)

  const loadTasks = useCallback(async (append = false, currentCount = 0) => {
    setLoading(true)
    try {
      // 分页加载：后端按页切片（返回仍是数组），用"返回条数是否等于 limit"判断有无下一页。
      // 之前一次性拉整表（每条含 summary，74 条就 212KB），任务量上来后首屏明显变慢。
      // offset 由调用方传入（而不是读 tasks.length），否则 useCallback 会依赖 tasks，
      // 追加后触发 effect 再加载，形成循环。
      const offset = append ? currentCount : 0
      const data = await fetchScanTasks({ limit: PAGE_SIZE, offset })
      const rows = data || []
      setHasMore(rows.length === PAGE_SIZE)
      setTasks((prev) => (append ? [...prev, ...rows] : rows))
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
      <PageHeader
        title={t('scan.title', null, '扫描历史')}
        description={`共 ${filtered.length} 条任务，支持按项目名搜索与状态筛选`}
        extra={(
          <>
            <Button variant="outlined" startIcon={<RefreshIcon />} aria-label="scan-history-refresh" onClick={() => loadTasks()} sx={{ textTransform: 'none', borderRadius: 6 }}>
              {t('common.refresh', null, '刷新')}
            </Button>
            <Button variant="contained" startIcon={<AddIcon />} onClick={() => navigate('/scans')} sx={{ textTransform: 'none', borderRadius: 6 }}>
              {t('scan.newScan', null, '新建扫描')}
            </Button>
          </>
        )}
      />

      {notice && <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>}
      {error && <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError('')}>{error}</Alert>}

      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2, flexWrap: 'wrap', gap: 1 }}>
        <TextField
          size="small"
          placeholder={t('scan.searchPlaceholder', null, '按项目名称搜索')}
          inputProps={{ 'aria-label': 'scan-history-search' }}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          sx={{ maxWidth: 360 }}
          InputProps={{ startAdornment: (<InputAdornment position="start"><SearchIcon sx={{ color: '#9e9e9e' }} /></InputAdornment>) }}
        />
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
                      <SearchIcon sx={{ fontSize: 40, color: '#cbd5e1' }} />
                      <Typography variant="body2">暂无匹配的扫描任务</Typography>
                      <Button size="small" variant="outlined" onClick={() => navigate('/scans')} sx={{ textTransform: 'none' }}>
                        新建扫描
                      </Button>
                    </Box>
                  </TableCell>
                </TableRow>
              )}
              {!loading && filtered.map((task) => {
                const meta = STATUS_META[task.status] || { label: task.status, color: '#8C8C8C', bg: '#F5F5F5' }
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
                      <Typography variant="body2" sx={{ fontWeight: 600, color: (summary.total_findings || 0) > 0 ? '#F5222D' : 'inherit' }}>
                        {summary.total_findings ?? 0}
                      </Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>组件 {summary.total_components ?? 0}</Typography>
                    </TableCell>
                    <TableCell><Typography variant="caption">{formatDateTime(task.createdAt)}</Typography></TableCell>
                    <TableCell align="center">
                      <Tooltip title="任务详情">
                        <IconButton size="small" aria-label={`scan-task-detail-${task.id}`} onClick={(e) => { e.stopPropagation(); navigate(`/scans/${task.id}`) }} sx={{ color: 'var(--os-accent)' }}>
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
                          <IconButton size="small" aria-label={`scan-task-cancel-${task.id}`} onClick={(e) => handleCancel(task, e)} sx={{ color: '#F5222D' }}>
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
        {hasMore && (
          <Box sx={{ display: 'flex', justifyContent: 'center', mt: 2 }}>
            <Button
              variant="text"
              disabled={loading}
              aria-label="scan-history-load-more"
              onClick={() => loadTasks(true, tasks.length)}
              sx={{ textTransform: 'none' }}
            >
              {t('scan.loadMore', null, '加载更多')}
              （{t('scan.loadMoreShown', { count: tasks.length }, `已显示 ${tasks.length} 条`)}）
            </Button>
          </Box>
        )}
      </Card>
    </Box>
  )
}