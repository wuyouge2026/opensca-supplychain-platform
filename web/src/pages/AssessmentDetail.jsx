import React, { useCallback, useEffect, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import {
  autofillChecklistAssessment,
  fetchChecklistAssessment,
} from '../api/client'
import ChecklistFillTab from './ChecklistFillTab'
import ChecklistReportTab from './ChecklistReportTab'

/**
 * 作业详情（第一步：作业头与绑定扫描 + 自动回填）。
 *
 * 逐条填写 Tab 与合成/报告页签是后两步，本页先给出"这个作业是什么、绑了哪次扫描、
 * 机器判定跑出来什么"——这三件事决定了后面两步能不能用。
 */
export default function AssessmentDetail() {
  const { assessmentId } = useParams()
  const navigate = useNavigate()
  const [assessment, setAssessment] = useState(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [autofill, setAutofill] = useState(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      setAssessment(await fetchChecklistAssessment(assessmentId))
    } catch (err) {
      setError(err?.response?.data?.message || err?.message || '加载作业失败')
    } finally {
      setLoading(false)
    }
  }, [assessmentId])

  useEffect(() => {
    load()
  }, [load])

  const doAutofill = useCallback(async () => {
    setBusy('autofill')
    setError('')
    try {
      setAutofill(await autofillChecklistAssessment(assessmentId))
      await load()
    } catch (err) {
      setError(err?.response?.data?.message || err?.message || '自动回填失败')
    } finally {
      setBusy('')
    }
  }, [assessmentId, load])

  // 后端未给出模板版本号时退回裸版本 ID（不编造）；版本号才能真正让人对上是哪版检查表
  const versionLabel = assessment?.templateVersionNo
    ? `v${assessment.templateVersionNo}`
    : `#${assessment?.templateVersionId ?? '—'}`

  return (
    <Box>
      <Button size="small" onClick={() => navigate('/checklist/assessments')} sx={{ mb: 1 }}>
        ← 返回作业列表
      </Button>

      {error ? (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError('')}>
          {error}
        </Alert>
      ) : null}

      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent>
          {loading ? (
            <CircularProgress size={20} />
          ) : (
            <>
              <Typography variant="h6" sx={{ fontWeight: 700, mb: 0.5 }}>
                {assessment?.name || `作业 #${assessmentId}`}
              </Typography>
              <Stack direction="row" spacing={1} flexWrap="wrap">
                <Chip size="small" label={`作业 #${assessment?.assessmentId}`} />
                <Chip size="small" label={`项目 #${assessment?.projectId}`} />
                <Chip size="small" label={`模板版本 ${versionLabel}`} />
                <Chip size="small" variant="outlined" label={assessment?.status} />
                <Chip size="small" label={`被评估方 ${assessment?.assessorOrg || '—'}`} />
              </Stack>
            </>
          )}
        </CardContent>
      </Card>

      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>
            绑定的扫描任务（技术事实基准）
          </Typography>
          {assessment?.scans?.length ? (
            <Stack direction="row" spacing={1} flexWrap="wrap">
              {assessment.scans.map((scan) => (
                <Chip
                  key={scan.scanTaskId}
                  label={`#${scan.scanTaskId} · ${scan.status}${scan.isPrimary ? ' · 主扫描' : ''}`}
                  color={scan.isPrimary ? 'primary' : 'default'}
                  variant={scan.isPrimary ? 'filled' : 'outlined'}
                />
              ))}
            </Stack>
          ) : (
            <Alert severity="warning">
              还没有绑定扫描任务——没有技术事实，自动回填与"结合技术检测"就不会成立。
            </Alert>
          )}
        </CardContent>
      </Card>

      <Card sx={{ borderRadius: 2 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>
            自动回填（结合技术检测）
          </Typography>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap">
            <Button
              variant="contained"
              disabled={busy === 'autofill'}
              onClick={doAutofill}
            >
              {busy === 'autofill' ? <CircularProgress size={18} /> : '执行自动回填'}
            </Button>
            <Typography variant="body2" color="text.secondary">
              只写机器判定与生效值，**不动人工判定**；无数据不预填。
            </Typography>
          </Stack>

          {autofill ? (
            <Box sx={{ mt: 1.5 }}>
              <Stack direction="row" spacing={1} flexWrap="wrap">
                <Chip color="primary" label={`预填 ${autofill.filled} 条`} />
                <Chip label={`跳过 ${autofill.skippedCount} 条`} />
                {autofill.effectiveChanges ? (
                  <Chip color="warning" label={`生效值变化 ${autofill.effectiveChanges} 条`} />
                ) : null}
                <Chip variant="outlined" label={autofill.autoRulesStatus || '绑定表状态未知'} />
              </Stack>
              {autofill.skippedSample?.length ? (
                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>
                  跳过示例：
                  {autofill.skippedSample
                    .map((row) => `${row.itemNo}（${row.reason}）`)
                    .join('；')}
                </Typography>
              ) : null}
            </Box>
          ) : null}

          <Alert severity="info" sx={{ mt: 2 }}>
            还剩：<strong>合成与报告页签</strong>（重算快照、材料缺口、生成/下载报告）。
          </Alert>
        </CardContent>
      </Card>

      <ChecklistFillTab assessmentId={assessmentId} onChanged={load} />

      <ChecklistReportTab assessmentId={assessmentId}
                           canGenerate={Boolean(assessment?.scans?.length)} />
    </Box>
  )
}