import React, { useCallback, useEffect, useMemo, useState } from 'react'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TablePagination from '@mui/material/TablePagination'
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
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import RefreshIcon from '@mui/icons-material/Refresh'
import { formatDateTime, exportCsv } from '../utils'
import { searchAuditLogs, fetchAuditActions } from '../api/client'

/** 服务端单页上限：与后端 pageSize 钳制一致（AuditService.MAX_PAGE_SIZE）。 */
const MAX_PAGE_SIZE = 500
/** 服务端每页档位（20/50/100/200/500）。 */
const PAGE_SIZE_OPTIONS = [20, 50, 100, 200, 500]

/** 动作 → 展示色的前缀映射：动作是模块前缀的英文常量（SCAN_* / CHECKLIST_* / AUTH_*）。 */
function actionColor(action) {
  const text = String(action || '')
  if (text.startsWith('AUTH_')) return 'var(--os-accent)'
  if (text.startsWith('SCAN_')) return '#52C41A'
  if (text.startsWith('CHECKLIST_')) return '#FA8C16'
  if (text.startsWith('REPORT_') || text.startsWith('COMPOSITE_') || text.startsWith('CUSTOMER_REPORT_')) return '#13C2C2'
  if (text.startsWith('COPILOT_')) return '#722ED1'
  if (text.startsWith('CANCEL_')) return '#F5222D'
  return '#8c8c8c'
}

/** 把任意 detail（对象 / 数组 / 标量 / null）pretty 成字符串；React 文本插值即转义。 */
function formatDetail(detail) {
  if (detail === null || detail === undefined) return ''
  if (typeof detail === 'string') return detail
  try {
    return JSON.stringify(detail, null, 2)
  } catch {
    // 循环引用等极端情况：退回 String，不让一行脏数据把整页拖垮
    return String(detail)
  }
}

/**
 * 审计中心（2026-12-17 P1 重建）。
 *
 * 三条与旧版的差异（都是审计「可追责」的直接修复）：
 *  - **服务端分页**：旧版不传 limit（后端默认 100），永远只见最近 100 条；现在
 *    GET /audit/search 携带 page/pageSize，total 来自 COUNT，翻页可达任意历史行。
 *  - **动作字典来自库**：旧版下拉把 LOGIN/SCAN 等想象中的动作名写死，与库里 74 种
 *    真实动作大面积错位（选中即空表）；现在 GET /audit/actions 返回真实动作名 + 条数。
 *  - **detail 可见可检索**：detail_json（谁改了什么、角色 before/after）此前完全不可见；
 *    现在表格行可打开详情弹窗（pretty-print、React 文本插值天然转义），检索框对它做
 *    服务端 LIKE。
 */
export default function AuditCenter() {
  const [rows, setRows] = useState([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(0)
  const [pageSize, setPageSize] = useState(20)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [actionFilter, setActionFilter] = useState('')
  const [targetFilter, setTargetFilter] = useState('')
  const [query, setQuery] = useState('')
  const [actions, setActions] = useState([])
  const [detailRow, setDetailRow] = useState(null)
  // 已提交进查询的过滤器（点「查询」才生效，避免每敲一个字符就打一次后端）
  const [applied, setApplied] = useState({ action: '', targetType: '', q: '' })

  const loadLogs = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const data = await searchAuditLogs({
        action: applied.action,
        targetType: applied.targetType,
        q: applied.q,
        page,
        pageSize,
      })
      setRows(Array.isArray(data?.items) ? data.items : [])
      setTotal(Number(data?.total) || 0)
    } catch (err) {
      setError(err.message || '加载审计日志失败')
    } finally {
      setLoading(false)
    }
  }, [applied, page, pageSize])

  useEffect(() => {
    loadLogs()
  }, [loadLogs])

  useEffect(() => {
    fetchAuditActions()
      .then((list) => setActions(list))
      .catch(() => setActions([]))
  }, [])

  /** 应用过滤器并回到第一页（过滤条件变了，当前页码多半不存在了）。 */
  const handleFilter = () => {
    setPage(0)
    setApplied({ action: actionFilter, targetType: targetFilter, q: query.trim() })
  }

  /**
   * 导出当前过滤器命中的日志（服务端取数，上限 500 条）。
   *
   * 为什么是"当前过滤器的前 500 条"而不是全量：审计接口按 LIMIT 取数，为导出再开
   * 流式端点属于重复建设；超过 500 条时显式告知被截断，不让人误以为导出了全量。
   * 导出列含 detail：审计「可追责」的核心载荷不能在导出里缺席。
   */
  const handleExport = async () => {
    try {
      const data = await searchAuditLogs({
        action: applied.action,
        targetType: applied.targetType,
        q: applied.q,
        page: 0,
        pageSize: MAX_PAGE_SIZE,
      })
      const items = Array.isArray(data?.items) ? data.items : []
      const headers = ['日志编号', '操作者', '操作类型', '目标类型', '目标 ID', '时间', '详情']
      const rowsOut = items.map((log) => [
        log.id, log.actor || '', log.action || '', log.targetType || '', log.targetId || '',
        log.createdAt ? formatDateTime(log.createdAt) : '',
        formatDetail(log.detail),
      ])
      exportCsv(`opensca-audit-${new Date().toISOString().slice(0, 10)}.csv`, headers, rowsOut)
      const exported = Number(data?.total) || items.length
      if (exported > items.length) {
        setError(`命中 ${exported} 条，导出仅含最新 ${items.length} 条（上限 ${MAX_PAGE_SIZE}）——请用过滤器缩小范围后再导出`)
      }
    } catch (err) {
      setError(err.message || '导出审计日志失败')
    }
  }

  const detailText = useMemo(() => formatDetail(detailRow?.detail), [detailRow])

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
          <Button
            variant="outlined"
            startIcon={<FileDownloadIcon />}
            aria-label="audit-export"
            onClick={handleExport}
            disabled={loading || total === 0}
            sx={{ textTransform: 'none', borderRadius: 6 }}
          >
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
                <InputLabel id="audit-action-filter-label">操作类型</InputLabel>
                <Select
                  labelId="audit-action-filter-label"
                  id="audit-action-filter"
                  inputProps={{ 'aria-label': 'audit-action-select' }}
                  value={actionFilter}
                  label="操作类型"
                  onChange={(e) => setActionFilter(e.target.value)}
                >
                  <MenuItem value="">全部</MenuItem>
                  {actions.map((item) => (
                    <MenuItem key={item.action} value={item.action}>
                      {item.action}（{item.count}）
                    </MenuItem>
                  ))}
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
            <Grid item xs={12} sm={3}>
              <TextField
                fullWidth
                size="small"
                label="详情检索"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="detail_json 包含…"
              />
            </Grid>
            <Grid item xs={12} sm={1}>
              <Button
                variant="contained"
                size="small"
                onClick={handleFilter}
                aria-label="audit-apply-filters"
                sx={{ textTransform: 'none' }}
              >
                查询
              </Button>
            </Grid>
          </Grid>
        </CardContent>
      </Card>

      {error ? (
        <Alert
          severity={error.includes('导出仅含') ? 'warning' : 'error'}
          sx={{ mb: 2 }}
          onClose={() => setError('')}
          data-testid="audit-notice"
        >
          {error}
        </Alert>
      ) : null}

      {/* Logs Table */}
      <Card sx={{ borderRadius: 2 }}>
        {loading ? (
          <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}>
            <CircularProgress />
          </Box>
        ) : (
        <>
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
                <TableCell sx={{ fontWeight: 600 }}>详情</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7}>
                    <Typography sx={{ textAlign: 'center', py: 4, color: 'text.secondary' }}>
                      暂无审计日志
                    </Typography>
                  </TableCell>
                </TableRow>
              ) : (rows.map((log) => (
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
                  <TableCell>
                    {log.detail && Object.keys(log.detail).length > 0 ? (
                      <Button
                        size="small"
                        sx={{ px: 1, minWidth: 0, fontSize: 11, textTransform: 'none' }}
                        onClick={() => setDetailRow(log)}
                      >
                        查看
                      </Button>
                    ) : (
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>--</Typography>
                    )}
                  </TableCell>
                </TableRow>
              )))}
            </TableBody>
          </Table>
        </TableContainer>
        <TablePagination
          component="div"
          count={total}
          page={page}
          onPageChange={(event, next) => setPage(next)}
          rowsPerPage={pageSize}
          onRowsPerPageChange={(event) => {
            setPageSize(Number(event.target.value))
            setPage(0)
          }}
          rowsPerPageOptions={PAGE_SIZE_OPTIONS}
          labelRowsPerPage="每页"
          labelDisplayedRows={({ from, to, count }) => `${from}-${to} / ${count}`}
        />
        </>
        )}
      </Card>

      {/* 详情弹窗：pretty-print 的 detail_json；React 文本插值天然转义，无 XSS 面 */}
      <Dialog
        open={Boolean(detailRow)}
        onClose={() => setDetailRow(null)}
        maxWidth="md"
        fullWidth
      >
        <DialogTitle sx={{ fontWeight: 600 }}>
          审计详情{detailRow ? ` · #${detailRow.id} · ${detailRow.action}` : ''}
        </DialogTitle>
        <DialogContent>
          {detailRow ? (
            <>
              <Grid container spacing={1} sx={{ mb: 1.5 }}>
                <Grid item xs={6} sm={3}>
                  <Typography variant="caption" color="text.secondary">操作者</Typography>
                  <Typography variant="body2">{detailRow.actor || '--'}</Typography>
                </Grid>
                <Grid item xs={6} sm={3}>
                  <Typography variant="caption" color="text.secondary">目标</Typography>
                  <Typography variant="body2">
                    {detailRow.targetType || '--'}{detailRow.targetId ? ` #${detailRow.targetId}` : ''}
                  </Typography>
                </Grid>
                <Grid item xs={6} sm={3}>
                  <Typography variant="caption" color="text.secondary">时间</Typography>
                  <Typography variant="body2">
                    {detailRow.createdAt ? formatDateTime(detailRow.createdAt) : '--'}
                  </Typography>
                </Grid>
              </Grid>
              <Box
                component="pre"
                data-testid="audit-detail-json"
                sx={{
                  m: 0, p: 1.5, bgcolor: 'action.hover', borderRadius: 1,
                  fontFamily: 'monospace', fontSize: 12, overflow: 'auto',
                  maxHeight: 420, whiteSpace: 'pre-wrap', wordBreak: 'break-word',
                }}
              >
                {detailText || '（该条日志没有 detail 内容）'}
              </Box>
            </>
          ) : null}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDetailRow(null)}>关闭</Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}
