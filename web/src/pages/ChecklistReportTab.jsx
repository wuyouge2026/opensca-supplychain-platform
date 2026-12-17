import React, { useCallback, useEffect, useState } from 'react';
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Collapse from '@mui/material/Collapse'
import Grid from '@mui/material/Grid'
import LinearProgress from '@mui/material/LinearProgress'
import Stack from '@mui/material/Stack'
import TextField from '@mui/material/TextField'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Typography from '@mui/material/Typography'
import {
  downloadChecklistReport,
  fetchChecklistMissingMaterials,
  fetchChecklistReportBlocks,
  fetchChecklistSummary,
  generateChecklistReport,
  recomputeChecklistSummary,
  saveChecklistReportBlocks,
} from '../api/client';

/** 否决门结果 → 展示色。 */
const GATE_COLORS = {
  通过: 'success',
  不通过: 'error',
  部分通过: 'warning',
  未评估: 'default',
}

/**
 * 从错误里取后端给的可读原因。
 *
 * 后端对两类情况都返回可读 400：`尚未合成：请先调用 POST /summary:recompute`、
 * `报告渲染未通过：… 缺少根键: standards；…`。这里原样透出，并按情况给下一步动作。
 */
export function backendMessage(error) {
  return (
    error?.response?.data?.message ||
    error?.response?.data?.error ||
    error?.message ||
    '请求失败'
  )
}

/** 报告渲染被拒时，把"缺哪些章节根键"抽出来（后端已经列在消息里）。 */
export function missingRootsFrom(message) {
  // 必须全局匹配：后端消息形如「缺少根键: standards；缺少根键: products；…」，
  // 只取第一项的话界面永远只显示一个缺项，而“列全待补清单”正是这段代码的意义
  // （这个 bug 是渲染测试抓到的）
  const matches = [...String(message).matchAll(/缺少根键[:：]\s*([^；;。]+)/g)]
  return matches.map((match) => match[1].trim()).filter(Boolean)
}

/**
 * 报告页签：合成快照 + 材料缺口 + 生成/下载报告。
 *
 * 三个口径在界面上的呈现方式：
 *  - **快照优先**：`GET /summary` 读的是落库快照（报告口径的冻结结果）。没有快照时后端返回
 *    可读的 400「尚未合成」，界面**直接给出重算按钮**，而不是实时算一个临时数；
 *  - **缺章节数据是可预期状态**：引擎需要服务侧装配的章节（标准清单/产品清单/风险与处置/证据清单等），
 *    缺了就会拒回并**逐条列出缺哪些根键**——页面把它当成"待补齐清单"展示，不当成系统故障；
 *  - **下载走流式接口**，不另开页面。
 *
 * 权限口径（2026-12-17 审计 P1）：重算/生成/保存章节数据都是 checklist:manage 的写端点；
 * canManage=false 时这些按钮禁用。下载是 GET 读端点（后端无注解），保持可用。
 */
export default function ChecklistReportTab({ assessmentId, canGenerate = true, canManage = true }) {
  const [summary, setSummary] = useState(null)
  const [notComputed, setNotComputed] = useState(false)
  const [missing, setMissing] = useState(null)
  const [report, setReport] = useState(null)
  const [busy, setBusy] = useState('')
  // 章节数据（12 张无事实源的表）：JSON 文本，生成报告时随请求带上；空则只用后端自动值
  const [blocksText, setBlocksText] = useState('')
  const [blocksOpen, setBlocksOpen] = useState(false)
  // 章节数据是否已落到作业上（改过编辑框就变脏，再次保存才回到“已保存”）
  const [blocksSaved, setBlocksSaved] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const loadSummary = useCallback(async () => {
    setError('')
    try {
      setSummary(await fetchChecklistSummary(assessmentId))
      setNotComputed(false)
    } catch (err) {
      const message = backendMessage(err)
      if (String(message).includes('尚未合成')) {
        setSummary(null)
        setNotComputed(true)
      } else {
        setError(message)
      }
    }
  }, [assessmentId])

  const loadMissing = useCallback(async () => {
    try {
      const data = await fetchChecklistMissingMaterials(assessmentId)
      setMissing(Array.isArray(data) ? data : [])
    } catch (err) {
      setError(backendMessage(err))
    }
  }, [assessmentId])

  /** 把已保存的章节数据读回来铺进编辑框（刷新不丢）。 */
  const loadBlocks = useCallback(async () => {
    try {
      const stored = await fetchChecklistReportBlocks(assessmentId)
      if (stored && Object.keys(stored).length) {
        setBlocksText(JSON.stringify(stored, null, 2))
        setBlocksSaved(true)
      }
    } catch (err) {
      setError(backendMessage(err))
    }
  }, [assessmentId])

  useEffect(() => {
    loadSummary()
    loadMissing()
    loadBlocks()
  }, [loadSummary, loadMissing, loadBlocks])

  const doRecompute = useCallback(async () => {
    setBusy('recompute')
    setError('')
    try {
      setSummary(await recomputeChecklistSummary(assessmentId))
      setNotComputed(false)
      setNotice('合成已重算并落快照')
      await loadMissing()
    } catch (err) {
      setError(backendMessage(err))
    } finally {
      setBusy('')
    }
  }, [assessmentId, loadMissing])

  /** 保存章节数据到作业（一次填写、多次复用；不存的话刷新就没了）。 */
  const doSaveBlocks = useCallback(async () => {
    setBusy('blocks')
    setError('')
    setNotice('')
    let parsed = {}
    if (blocksText.trim()) {
      try {
        parsed = JSON.parse(blocksText)
      } catch (err) {
        setError(`章节数据不是合法 JSON：${err.message}`)
        setBusy('')
        return
      }
    }
    try {
      await saveChecklistReportBlocks(assessmentId, parsed)
      setBlocksSaved(true)
      setNotice('章节数据已保存到该作业（生成报告时自动带上）')
    } catch (err) {
      setError(backendMessage(err))
    } finally {
      setBusy('')
    }
  }, [assessmentId, blocksText])

  const doGenerate = useCallback(async () => {
    setBusy('report')
    setError('')
    setNotice('')
    let blocks = {}
    if (blocksText.trim()) {
      try {
        blocks = JSON.parse(blocksText)
      } catch (err) {
        // 写坏了就不发请求：否则报的是“渲染失败”而不是“JSON 写错了”
        setError(`章节数据不是合法 JSON：${err.message}`)
        setBusy('')
        return
      }
    }
    try {
      setReport(await generateChecklistReport(assessmentId, { blocks }))
    } catch (err) {
      setError(backendMessage(err))
    } finally {
      setBusy('')
    }
  }, [assessmentId])

  const doDownload = useCallback(async () => {
    setBusy('download')
    setError('')
    try {
      const response = await downloadChecklistReport(assessmentId)
      const blob = response?.data instanceof Blob ? response.data : response
      if (!(blob instanceof Blob)) {
        throw new Error('下载内容不是文件流')
      }
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `检查表报告-${assessmentId}.docx`
      document.body.appendChild(link)
      link.click()
      document.body.removeChild(link)
      URL.revokeObjectURL(url)
    } catch (err) {
      setError(backendMessage(err))
    } finally {
      setBusy('')
    }
  }, [assessmentId])

  const overall = summary?.overall || {}
  const missingRoots = missingRootsFrom(error)
  const missingColumns = missing?.length ? Object.keys(missing[0]) : []

  return (
    <Card sx={{ borderRadius: 2, mt: 2 }}>
      <CardContent>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1, flexWrap: 'wrap' }}>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, flexGrow: 1 }}>
            合成与报告
          </Typography>
          <Button size="small" variant="outlined" disabled={busy === 'recompute' || !canManage} onClick={doRecompute}>
            {busy === 'recompute' ? <CircularProgress size={16} /> : '重算合成'}
          </Button>
          <Button size="small" variant="contained"
                  disabled={busy === 'report' || !canGenerate || !canManage} onClick={doGenerate}>
            {busy === 'report' ? <CircularProgress size={16} /> : '生成报告'}
          </Button>
          {/* 禁用的按钮必须自己说明缺什么，否则就是个沉默的死按钮 */}
          {!canManage ? (
            <Typography variant="caption" color="text.secondary">
              当前账号没有「检查表管理」权限（checklist:manage），写操作请联系管理员授予
            </Typography>
          ) : !canGenerate ? (
            <Typography variant="caption" color="text.secondary">
              需先绑定扫描任务并重算快照
            </Typography>
          ) : null}
          <Button size="small" disabled={busy === 'download'} onClick={doDownload}>
            下载报告
          </Button>
        </Box>

        {!canGenerate ? (
          <Alert severity="warning" sx={{ mb: 1 }}>
            这个作业还没有绑定扫描任务——没有技术事实就不该出报告（生成会被拒回“缺少根键 evidence”）。
            请先在作业详情里绑定扫描任务。
          </Alert>
        ) : null}

        <Box sx={{ mb: 1 }}>
          <Button size="small" onClick={() => setBlocksOpen((prev) => !prev)}>
            {blocksOpen ? '收起章节数据' : '填写章节数据（12 张无事实源的表，选填）'}
          </Button>
          {blocksSaved ? (
            <Chip size="small" color="success" label="已保存到作业" sx={{ ml: 1 }} />
          ) : null}
          {blocksText.trim() && !blocksSaved ? (
            <Chip size="small" color="info" label="有改动未保存" sx={{ ml: 1 }} />
          ) : null}
        </Box>

        <Collapse in={blocksOpen} timeout="auto" unmountOnExit>
          <Alert severity="info" sx={{ mb: 1 }}>
            这几张表没有事实源，需要人工提供；留空时会渲染成“未填写”（不影响其他章节）。
            可填根键：{' '}
            <code>standards / products / methods / t5 / t28 / t46 / risks / treatments /
              cycle_tasks / maturity_stages / priorities / distribution</code>
            <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.5 }}>
              格式：一个 JSON 对象，键为上面的根键；表格类根键给数组，每项是对象（字段与报告表头对应）。
            </Typography>
          </Alert>
          <TextField
            fullWidth
            multiline
            minRows={6}
            maxRows={18}
            size="small"
            placeholder={'{\n  "standards": [{"no": "1", "name": "GB/T 43698—2024", "version": "2024"}],\n  "t28": {"strength": "…", "improve": "…", "weak": "…"}\n}'}
            value={blocksText}
            onChange={(event) => { setBlocksText(event.target.value); setBlocksSaved(false) }}
            sx={{ mb: 1, fontFamily: 'monospace', fontSize: 12 }}
          />
          <Stack direction="row" spacing={1} alignItems="center">
            <Button size="small" variant="contained" disabled={busy === 'blocks' || !canManage}
                    onClick={doSaveBlocks}>
              {busy === 'blocks' ? '保存中…' : '保存到作业'}
            </Button>
            <Button size="small" disabled={!blocksText}
                    onClick={() => { setBlocksText(''); setBlocksSaved(false) }}>
              清空
            </Button>
            <Typography variant="caption" color="text.secondary" sx={{ alignSelf: 'center' }}>
              保存到作业后，生成报告会自动带上（不保存则只在本次生成时生效）。
            </Typography>
          </Stack>
        </Collapse>

        {error ? (
          <Alert severity={missingRoots.length ? 'warning' : 'error'} sx={{ mb: 1 }}
                 onClose={() => setError('')}>
            {missingRoots.length ? (
              <>
                报告还缺这些章节数据（需服务侧装配，不属于引擎能推导的部分）：
                <Box component="ul" sx={{ pl: 2, m: 0 }}>
                  {missingRoots.map((root) => (
                    <li key={root}>
                      <Typography variant="body2">{root}</Typography>
                    </li>
                  ))}
                </Box>
              </>
            ) : (
              error
            )}
          </Alert>
        ) : null}
        {notice ? (
          <Alert severity="success" sx={{ mb: 1 }} onClose={() => setNotice('')}>
            {notice}
          </Alert>
        ) : null}

        {notComputed ? (
          <Alert severity="info" icon={false} sx={{ mb: 1 }}>
            还没有合成快照。报告的口径以**快照**为准（刻意不实时算，避免把"临时数"当成报告结论）——
            点「重算合成」生成快照。
          </Alert>
        ) : null}

        {summary ? (
          <>
            <Stack direction="row" spacing={1} flexWrap="wrap" sx={{ mb: 1 }}>
              <Chip color="primary" label={`覆盖率 ${(Number(summary.coverageRate) * 100).toFixed(1)}%`} />
              <Chip label={`已判 ${summary.assessedTotal}/${summary.itemTotal}`} />
              <Chip label={`得分 ${summary.earnedScore}/${summary.fullScore}`} />
              <Chip color="info" label={`得分率 ${summary.scoreRate}%`} />
              <Chip color={summary.vetoPassed ? 'success' : 'error'}
                    label={`否决门 ${summary.vetoPassed ? '通过' : '不通过'}`} />
              <Chip color="warning" label={`冲突 ${summary.conflictCount}`} />
              <Chip variant="outlined" label={summary.conclusion} />
              <Chip variant="outlined" label={`引擎 ${summary.engineVersion}`} />
            </Stack>

            <Grid container spacing={2}>
              <Grid item xs={12} md={6}>
                <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                  材料缺口
                </Typography>
                {missing === null ? (
                  <LinearProgress />
                ) : missing.length ? (
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        {missingColumns.map((column) => (
                          <TableCell key={column}>{column}</TableCell>
                        ))}
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {missing.slice(0, 20).map((row, index) => (
                        <TableRow key={index}>
                          {missingColumns.map((column) => (
                            <TableCell key={column}>
                              <Typography variant="caption">
                                {String(row[column] ?? '').slice(0, 40)}
                              </Typography>
                            </TableCell>
                          ))}
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                ) : (
                  <Typography variant="body2" color="text.secondary">
                    没有材料缺口（所有条款都已判定）
                  </Typography>
                )}
                {missing?.length > 20 ? (
                  <Typography variant="caption" color="text.secondary">
                    仅显示前 20 条，共 {missing.length} 条
                  </Typography>
                ) : null}
              </Grid>

              <Grid item xs={12} md={6}>
                <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                  口径与可复核性
                </Typography>
                <Typography variant="body2" color="text.secondary">
                  未评估 {summary.notAssessedTotal} 条 · 不适用 {summary.notApplicableTotal} 条（都不计入得分分母）
                  · 豁免 {summary.waivedCount} 条
                </Typography>
                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.5 }}>
                  计算时间 {summary.computedAt} · 输入指纹 {String(summary.payloadHash).slice(0, 12)}…
                  （同输入必同输出，供事后复核）
                </Typography>
                {report ? (
                  <Alert severity="success" sx={{ mt: 1 }}>
                    报告已生成：#{report.reportId} · {(report.sizeBytes / 1024).toFixed(1)} KB —— 点「下载报告」取回。
                  </Alert>
                ) : null}
              </Grid>
            </Grid>
          </>
        ) : null}
      </CardContent>
    </Card>
  )
}