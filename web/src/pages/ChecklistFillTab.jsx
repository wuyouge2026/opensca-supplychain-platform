import React, { useCallback, useEffect, useMemo, useState } from 'react';
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Checkbox from '@mui/material/Checkbox'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Collapse from '@mui/material/Collapse'
import Divider from '@mui/material/Divider'
import FormControl from '@mui/material/FormControl'
import InputLabel from '@mui/material/InputLabel'
import LinearProgress from '@mui/material/LinearProgress'
import MenuItem from '@mui/material/MenuItem'
import Select from '@mui/material/Select'
import Stack from '@mui/material/Stack'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import TextField from '@mui/material/TextField'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import {
  fetchChecklistResponses,
  saveChecklistResponse,
  saveChecklistResponsesBatch,
} from '../api/client';

/** 人工判定可选值：与后端枚举同名（枚举名给机器，中文给界面）。 */
export const VERDICT_OPTIONS = [
  { value: 'CONFORM', label: '符合' },
  { value: 'PARTIAL', label: '部分符合' },
  { value: 'NON_CONFORM', label: '不符合' },
  { value: 'NOT_ASSESSED', label: '未评估（留空即此）' },
  { value: 'NOT_APPLICABLE', label: '不适用' },
]

/** 生效判定的展示色。 */
const VERDICT_COLORS = {
  CONFORM: 'success',
  PARTIAL: 'warning',
  NON_CONFORM: 'error',
  NOT_ASSESSED: 'default',
  NOT_APPLICABLE: 'info',
}

const VERDICT_LABELS = Object.fromEntries(VERDICT_OPTIONS.map((item) => [item.value, item.label]))

/** 模块（条款号前缀，如 C2-1 → C2）——与后端合成的分组口径一致。 */
export function moduleOf(itemNo) {
  return String(itemNo || '').split('-')[0] || '未分组'
}

/** 行过滤：只看冲突 / 只看未评估 / 只看有机器判定。 */
export function filterRows(rows, { onlyConflict, onlyUnassessed, keyword }) {
  const text = String(keyword || '').trim().toLowerCase()
  return rows.filter((row) => {
    if (onlyConflict && !row.conflict) return false
    if (onlyUnassessed && row.effectiveVerdict !== 'NOT_ASSESSED') return false
    if (text && !(`${row.itemNo} ${row.content}`.toLowerCase().includes(text))) return false
    return true
  })
}

/**
 * 逐条填写 Tab：列表 + 单条保存 + 批量与冲突高亮。
 *
 * 三条口径在界面上显式体现（与后端一致，不额外解释）：
 *  1. **留空 = 未评估**：不选就是 NOT_ASSESSED，**绝不会被当成"不符合"**（不替被评估方下结论）；
 *  2. 保存后由后端**当场重算生效值与冲突**（取更严），界面只展示返回结果，不自己算；
 *  3. **机器判定不会被人工填写覆盖**，冲突时并排展示并标出"以更严者为准"。
 *
 * 权限口径（2026-12-17 审计 P1）：保存端点挂 checklist:manage。canManage=false 时
 * 保存控件禁用（只读查看），读取不受影响。
 */
export default function ChecklistFillTab({ assessmentId, onChanged, canManage = true }) {
  const [rows, setRows] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [saving, setSaving] = useState('')
  const [selected, setSelected] = useState([])
  const [onlyConflict, setOnlyConflict] = useState(false)
  const [onlyUnassessed, setOnlyUnassessed] = useState(false)
  const [keyword, setKeyword] = useState('')
  const [expanded, setExpanded] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const data = await fetchChecklistResponses(assessmentId)
      setRows(Array.isArray(data) ? data : [])
    } catch (err) {
      setError(err?.response?.data?.message || err?.message || '加载条款失败')
    } finally {
      setLoading(false)
    }
  }, [assessmentId])

  useEffect(() => {
    load()
  }, [load])

  const visible = useMemo(
    () => filterRows(rows, { onlyConflict, onlyUnassessed, keyword }),
    [rows, onlyConflict, onlyUnassessed, keyword],
  )
  const grouped = useMemo(() => {
    const map = new Map()
    for (const row of visible) {
      const key = moduleOf(row.itemNo)
      if (!map.has(key)) map.set(key, [])
      map.get(key).push(row)
    }
    return [...map.entries()].sort(([left], [right]) => left.localeCompare(right, 'en'))
  }, [visible])

  const stats = useMemo(() => {
    const judged = rows.filter((row) => row.effectiveVerdict !== 'NOT_ASSESSED').length
    return {
      total: rows.length,
      judged,
      conflicts: rows.filter((row) => row.conflict).length,
      percent: rows.length ? Math.round((judged / rows.length) * 100) : 0,
    }
  }, [rows])

  /** 单条保存：后端会用 /resolve 当场重算生效值与冲突，这里只合并返回值。 */
  const saveRow = useCallback(
    async (row, patch) => {
      setSaving(row.itemNo)
      setError('')
      setNotice('')
      try {
        const updated = await saveChecklistResponse(assessmentId, row.itemNo, {
          verdict: patch.verdict ?? row.verdict,
          situationNote: patch.situationNote ?? row.situationNote,
          responder: patch.responder ?? row.responder,
        })
        setRows((prev) =>
          prev.map((item) =>
            item.itemNo === row.itemNo
              ? {
                  ...item,
                  verdict: updated.manualVerdict || 'NOT_ASSESSED',
                  effectiveVerdict: updated.effectiveVerdict,
                  conflict: Boolean(updated.conflict),
                  conflictType: updated.conflictType,
                  score: updated.score,
                  ...patch,
                }
              : item,
          ),
        )
        setNotice(
          `${row.itemNo} 已保存：生效判定 ${VERDICT_LABELS[updated.effectiveVerdict] || updated.effectiveVerdict}` +
            (updated.conflict ? `（与实测冲突：${updated.conflictType}，取更严者）` : ''),
        )
        if (onChanged) onChanged()
      } catch (err) {
        // 保存失败不改本地状态：界面与库里保持一致
        setError(err?.response?.data?.message || err?.message || '保存失败')
      } finally {
        setSaving('')
      }
    },
    [assessmentId, onChanged],
  )

  /** 批量保存：部分成功语义，失败项逐条展示原因。 */
  const saveBatch = useCallback(
    async (verdict) => {
      const items = visible
        .filter((row) => selected.includes(row.itemNo))
        .map((row) => ({ itemNo: row.itemNo, verdict }))
      if (!items.length) {
        setError('先勾选要批量设置的条款')
        return
      }
      setSaving('batch')
      setError('')
      try {
        const result = await saveChecklistResponsesBatch(assessmentId, items)
        if (result?.failed?.length) {
          setError(
            `批量完成：成功 ${result.saved} 条，失败 ${result.failed.length} 条 —— ` +
              result.failed
                .slice(0, 3)
                .map((row) => `${row.itemNo}（${row.reason}）`)
                .join('；'),
          )
        } else {
          setNotice(`批量完成：${result?.saved ?? items.length} 条已设为 ${
            VERDICT_LABELS[verdict] || verdict
          }`)
        }
        await load()
        setSelected([])
        if (onChanged) onChanged()
      } catch (err) {
        setError(err?.response?.data?.message || err?.message || '批量保存失败')
      } finally {
        setSaving('')
      }
    },
    [assessmentId, visible, selected, load, onChanged],
  )

  const allVisibleSelected = visible.length > 0 && visible.every((row) => selected.includes(row.itemNo))

  return (
    <Card sx={{ borderRadius: 2, mt: 2 }}>
      <CardContent>
        <Box sx={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 1, mb: 1 }}>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, flexGrow: 1 }}>
            逐条填写
          </Typography>
          <TextField
            size="small"
            placeholder="搜索条款号/内容"
            value={keyword}
            onChange={(event) => setKeyword(event.target.value)}
            sx={{ width: 200 }}
          />
          <Button
            size="small"
            variant={onlyConflict ? 'contained' : 'outlined'}
            color={onlyConflict ? 'warning' : 'primary'}
            onClick={() => setOnlyConflict((prev) => !prev)}
          >
            只看冲突{stats.conflicts ? `（${stats.conflicts}）` : ''}
          </Button>
          <Button
            size="small"
            variant={onlyUnassessed ? 'contained' : 'outlined'}
            onClick={() => setOnlyUnassessed((prev) => !prev)}
          >
            只看未评估
          </Button>
        </Box>

        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1 }}>
          <LinearProgress
            variant="determinate"
            value={stats.percent}
            sx={{ flexGrow: 1, height: 6, borderRadius: 3 }}
          />
          <Typography variant="caption" sx={{ whiteSpace: 'nowrap' }}>
            已判 {stats.judged}/{stats.total} · 冲突 {stats.conflicts}
          </Typography>
        </Box>

        <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 1 }}>
          <strong>留空 = 未评估</strong>（不计入得分分母，也绝不算作"不符合"）；保存后由服务端当场重算
          生效值与冲突，取更严一方；机器判定只读，不会被人工填写覆盖。
        </Typography>

        {error ? (
          <Alert severity="error" sx={{ mb: 1 }} onClose={() => setError('')}>
            {error}
          </Alert>
        ) : null}
        {notice ? (
          <Alert severity="success" sx={{ mb: 1 }} onClose={() => setNotice('')}>
            {notice}
          </Alert>
        ) : null}

        {selected.length && canManage ? (
          <Stack
            direction="row"
            spacing={1}
            alignItems="center"
            sx={{ mb: 1, p: 1, bgcolor: 'action.hover', borderRadius: 1 }}
          >
            <Typography variant="body2">已选 {selected.length} 条</Typography>
            <Button size="small" variant="contained" disabled={saving === 'batch'}
                    onClick={() => saveBatch('NOT_APPLICABLE')}>
              批量置「不适用」
            </Button>
            <Button size="small" variant="outlined" disabled={saving === 'batch'}
                    onClick={() => saveBatch('CONFORM')}>
              批量置「符合」
            </Button>
            <Button size="small" onClick={() => setSelected([])}>
              清空选择
            </Button>
            {saving === 'batch' ? <CircularProgress size={16} /> : null}
          </Stack>
        ) : null}

        {loading ? <LinearProgress /> : null}

        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell padding="checkbox">
                <Checkbox
                  size="small"
                  checked={allVisibleSelected}
                  onChange={() =>
                    setSelected(allVisibleSelected ? [] : visible.map((row) => row.itemNo))
                  }
                />
              </TableCell>
              <TableCell sx={{ width: 90 }}>条款</TableCell>
              <TableCell>检查内容</TableCell>
              <TableCell sx={{ width: 150 }}>技术检测（只读）</TableCell>
              <TableCell sx={{ width: 190 }}>人工判定</TableCell>
              <TableCell sx={{ width: 150 }}>生效判定</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {grouped.map(([module, groupRows]) => (
              <React.Fragment key={module}>
                <TableRow>
                  <TableCell colSpan={6} sx={{ bgcolor: 'action.hover', py: 0.5 }}>
                    <Typography variant="caption" sx={{ fontWeight: 700 }}>
                      模块 {module}（{groupRows.length} 条）
                    </Typography>
                  </TableCell>
                </TableRow>
                {groupRows.map((row) => (
                  <React.Fragment key={row.itemNo}>
                    <TableRow
                      hover
                      sx={{ bgcolor: row.conflict ? 'warning.light' : 'inherit' }}
                    >
                      <TableCell padding="checkbox">
                        <Checkbox
                          size="small"
                          checked={selected.includes(row.itemNo)}
                          onChange={() =>
                            setSelected((prev) =>
                              prev.includes(row.itemNo)
                                ? prev.filter((item) => item !== row.itemNo)
                                : [...prev, row.itemNo],
                            )
                          }
                        />
                      </TableCell>
                      <TableCell>
                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                          {row.itemNo}
                        </Typography>
                        {row.isKey ? <Chip size="small" label="K" /> : null}
                      </TableCell>
                      <TableCell>
                        <Typography variant="body2" sx={{ fontSize: 12 }}>
                          {String(row.content || '').slice(0, 80)}
                          {String(row.content || '').length > 80 ? '…' : ''}
                        </Typography>
                        <Button
                          size="small"
                          sx={{ px: 0, minWidth: 0, fontSize: 11 }}
                          onClick={() => setExpanded(expanded === row.itemNo ? '' : row.itemNo)}
                        >
                          {expanded === row.itemNo ? '收起' : '展开说明/证据'}
                        </Button>
                      </TableCell>
                      <TableCell>
                        {row.machineVerdict ? (
                          <Tooltip title={row.machineReason || ''}>
                            <Chip
                              size="small"
                              variant="outlined"
                              color={VERDICT_COLORS[row.machineVerdict]}
                              label={VERDICT_LABELS[row.machineVerdict] || row.machineVerdict}
                            />
                          </Tooltip>
                        ) : (
                          <Typography variant="caption" color="text.secondary">
                            无数据（未预填）
                          </Typography>
                        )}
                        {row.autoRuleCode ? (
                          <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
                            {row.autoRuleCode}
                          </Typography>
                        ) : null}
                      </TableCell>
                      <TableCell>
                        <FormControl size="small" fullWidth>
                          <Select
                            value={row.verdict || 'NOT_ASSESSED'}
                            disabled={saving === row.itemNo || !canManage}
                            onChange={(event) => saveRow(row, { verdict: event.target.value })}
                          >
                            {VERDICT_OPTIONS.map((option) => (
                              <MenuItem key={option.value} value={option.value}>
                                {option.label}
                              </MenuItem>
                            ))}
                          </Select>
                        </FormControl>
                      </TableCell>
                      <TableCell>
                        <Chip
                          size="small"
                          color={VERDICT_COLORS[row.effectiveVerdict] || 'default'}
                          label={VERDICT_LABELS[row.effectiveVerdict] || row.effectiveVerdict}
                        />
                        {row.conflict ? (
                          <Tooltip
                            title={`实测 ${VERDICT_LABELS[row.machineVerdict] || '-'} / 人工 ${
                              VERDICT_LABELS[row.verdict] || '-'
                            }，二者冲突，以更严者为准（${row.conflictType}）`}
                          >
                            <Chip size="small" color="warning" label="冲突" sx={{ ml: 0.5 }} />
                          </Tooltip>
                        ) : null}
                        <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
                          得分 {row.score === null || row.score === undefined ? '—' : row.score}
                        </Typography>
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell colSpan={6} sx={{ py: 0, borderBottom: 'none' }}>
                        <Collapse in={expanded === row.itemNo} timeout="auto" unmountOnExit>
                          <Box sx={{ p: 1.5, bgcolor: 'action.hover', borderRadius: 1 }}>
                            <Typography variant="body2" sx={{ mb: 1 }}>
                              {row.content}
                            </Typography>
                            <Divider sx={{ mb: 1 }} />
                            <TextField
                              size="small"
                              fullWidth
                              label="情况说明"
                              defaultValue={row.situationNote || ''}
                              disabled={!canManage}
                              onBlur={(event) =>
                                event.target.value !== (row.situationNote || '') &&
                                saveRow(row, { situationNote: event.target.value })
                              }
                              sx={{ mb: 1 }}
                            />
                            <TextField
                              size="small"
                              fullWidth
                              label="应答人"
                              defaultValue={row.responder || ''}
                              disabled={!canManage}
                              onBlur={(event) =>
                                event.target.value !== (row.responder || '') &&
                                saveRow(row, { responder: event.target.value })
                              }
                            />
                            {row.machineReason ? (
                              <Typography variant="caption" color="text.secondary"
                                          sx={{ display: 'block', mt: 1 }}>
                                技术检测依据：{row.machineReason}
                              </Typography>
                            ) : null}
                          </Box>
                        </Collapse>
                      </TableCell>
                    </TableRow>
                  </React.Fragment>
                ))}
              </React.Fragment>
            ))}
            {!visible.length && !loading ? (
              <TableRow>
                <TableCell colSpan={6}>
                  <Typography variant="body2" color="text.secondary">
                    没有符合条件的条款。清掉右上角的筛选条件试试。
                  </Typography>
                </TableCell>
              </TableRow>
            ) : null}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  )
}
