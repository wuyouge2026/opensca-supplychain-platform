import React, { useCallback, useEffect, useMemo, useState } from 'react'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Grid from '@mui/material/Grid'
import Alert from '@mui/material/Alert'
import Chip from '@mui/material/Chip'
import Button from '@mui/material/Button'
import TextField from '@mui/material/TextField'
import MenuItem from '@mui/material/MenuItem'
import CircularProgress from '@mui/material/CircularProgress'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import IconButton from '@mui/material/IconButton'
import DeleteIcon from '@mui/icons-material/Delete'
import AddIcon from '@mui/icons-material/Add'
import DownloadIcon from '@mui/icons-material/Download'
import UploadFileIcon from '@mui/icons-material/UploadFile'
import RefreshIcon from '@mui/icons-material/Refresh'
import {
  applyLicensePolicyTemplate,
  deleteLicensePolicy,
  downloadWithAuth,
  fetchLicenseEvaluation,
  fetchLicensePolicies,
  fetchProjects,
  getLicenseAppendixUrl,
  upsertLicensePolicy,
} from '../api/client'

/** 结论配色：拒绝=红、需审查=橙、通过=绿。与后端 LicenseAction 一一对应。 */
export const ACTION_STYLE = {
  DENY: { label: '拒绝', color: '#cf1322', bg: '#fff1f0' },
  REVIEW: { label: '需审查', color: '#d46b08', bg: '#fff7e6' },
  ALLOW: { label: '通过', color: '#389e0d', bg: '#f6ffed' },
}

/**
 * 汇总卡数据。
 *
 * 为空的字段一律按 0 处理：接口在"项目没有组件"时会返回 0 而不是缺字段，
 * 但页面不能因为某个字段缺失就渲染出 undefined。
 */
export function buildSummaryCards(summary = {}) {
  return [
    { key: 'allow', label: '通过', value: Number(summary.allow || 0), ...ACTION_STYLE.ALLOW },
    { key: 'review', label: '需审查', value: Number(summary.review || 0), ...ACTION_STYLE.REVIEW },
    { key: 'deny', label: '拒绝', value: Number(summary.deny || 0), ...ACTION_STYLE.DENY },
    { key: 'undeclared', label: '未声明许可证', value: Number(summary.undeclared || 0), color: '#595959', bg: '#fafafa' },
  ]
}

/**
 * 许可证策略（P1 ⑤：策略即代码 + 义务清单）。
 *
 * 页面分两段，权限不同（服务端才是权威）：
 *   ① 判定结果：项目成员可看 —— 哪些组件通过/需审查/被拒，命中哪条规则、义务是什么；
 *   ② 策略配置：仅管理员 —— 普通成员请求会拿到 403，页面据实提示"仅管理员可配置"，不是静默隐藏。
 *
 * 展示红线：notice（未配置策略 / 组件未声明许可证）必须原样显示——
 * 否则"需审查"会被误读成"通过"。
 */
export default function LicensePolicy() {
  const [projects, setProjects] = useState([])
  const [projectId, setProjectId] = useState('')
  const [evaluation, setEvaluation] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [policies, setPolicies] = useState(null)
  const [policyError, setPolicyError] = useState('')
  const [busy, setBusy] = useState(false)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [draft, setDraft] = useState({ licenseId: '', action: 'REVIEW', obligation: '', note: '' })

  useEffect(() => {
    let mounted = true
    fetchProjects()
      .then((data) => {
        if (!mounted) return
        const list = data || []
        setProjects(list)
        setProjectId((prev) => (prev || (list[0] ? String(list[0].id) : '')))
      })
      .catch((err) => { if (mounted) setError(err.message || '项目列表加载失败') })
    return () => { mounted = false }
  }, [])

  const loadEvaluation = useCallback(async (id) => {
    if (!id) {
      setEvaluation(null)
      return
    }
    setLoading(true)
    try {
      const data = await fetchLicenseEvaluation(id)
      setEvaluation(data || null)
      setError('')
    } catch (err) {
      setError(err.message || '许可证判定加载失败')
      setEvaluation(null)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { loadEvaluation(projectId) }, [projectId, loadEvaluation])

  const loadPolicies = useCallback(async () => {
    try {
      const data = await fetchLicensePolicies()
      setPolicies(data || [])
      setPolicyError('')
    } catch (err) {
      // 非管理员会 403：这里说明原因，而不是把配置区静默藏起来（隐藏会让人以为"平台没有这个能力"）
      setPolicies(null)
      setPolicyError(err.message || '策略配置加载失败（该区域仅管理员可访问）')
    }
  }, [])

  useEffect(() => { loadPolicies() }, [loadPolicies])

  const summary = (evaluation && evaluation.summary) || {}
  const components = (evaluation && evaluation.components) || []
  const cards = useMemo(() => buildSummaryCards(summary), [summary])

  const savePolicy = async () => {
    setBusy(true)
    try {
      await upsertLicensePolicy(draft.licenseId.trim(), {
        action: draft.action,
        obligation: draft.obligation,
        note: draft.note,
      })
      setDialogOpen(false)
      setDraft({ licenseId: '', action: 'REVIEW', obligation: '', note: '' })
      await loadPolicies()
      await loadEvaluation(projectId)
    } catch (err) {
      setPolicyError(err.message || '保存策略失败')
    } finally {
      setBusy(false)
    }
  }

  const removePolicy = async (licenseId) => {
    setBusy(true)
    try {
      await deleteLicensePolicy(licenseId)
      await loadPolicies()
      await loadEvaluation(projectId)
    } catch (err) {
      setPolicyError(err.message || '删除策略失败')
    } finally {
      setBusy(false)
    }
  }

  const applyTemplate = async () => {
    setBusy(true)
    try {
      await applyLicensePolicyTemplate()
      await loadPolicies()
      await loadEvaluation(projectId)
    } catch (err) {
      setPolicyError(err.message || '导入模板失败')
    } finally {
      setBusy(false)
    }
  }

  const exportAppendix = async () => {
    if (!projectId) return
    setBusy(true)
    try {
      await downloadWithAuth(getLicenseAppendixUrl(projectId))
      setError('')
    } catch (err) {
      setError(err.message || '附录导出失败')
    } finally {
      setBusy(false)
    }
  }

  const needsObligation = draft.action === 'DENY'

  return (
    <Box>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, mb: 2.5, flexWrap: 'wrap' }}>
        <Typography variant="h4" sx={{ fontWeight: 600 }}>许可证策略</Typography>
        <TextField
          select size="small" label="项目" value={projectId} aria-label="license-project"
          onChange={(e) => setProjectId(e.target.value)} sx={{ minWidth: 220 }}
        >
          {projects.map((p) => <MenuItem key={p.id} value={String(p.id)}>{p.name}</MenuItem>)}
        </TextField>
        <Button
          size="small" variant="outlined" aria-label="license-refresh"
          startIcon={<RefreshIcon />} onClick={() => loadEvaluation(projectId)}
          sx={{ textTransform: 'none', borderRadius: 6 }}
        >
          刷新
        </Button>
        <Button
          size="small" variant="outlined" aria-label="license-appendix"
          startIcon={<DownloadIcon />} onClick={exportAppendix} disabled={!projectId || busy}
          sx={{ textTransform: 'none', borderRadius: 6 }}
        >
          导出义务与结论附录
        </Button>
      </Box>

      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}

      {loading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}><CircularProgress /></Box>
      ) : !evaluation ? (
        <Alert severity="info">请选择项目后查看许可证判定。</Alert>
      ) : (
        <>
          {/* notice 必须原样展示：未配置策略时"需审查"不是"通过" */}
          {evaluation.notice ? (
            <Alert severity="warning" sx={{ mb: 2 }} aria-label="license-notice">{evaluation.notice}</Alert>
          ) : null}

          <Grid container spacing={2} sx={{ mb: 2.5 }}>
            {cards.map((card) => (
              <Grid item xs={6} md={3} key={card.key}>
                <Card sx={{ borderRadius: 2, border: `1px solid ${card.bg}` }}>
                  <CardContent sx={{ textAlign: 'center', py: 2 }}>
                    <Typography variant="h4" sx={{ fontWeight: 700, color: card.color }} aria-label={`license-${card.key}`}>
                      {card.value}
                    </Typography>
                    <Typography variant="body2" sx={{ color: 'text.secondary' }}>{card.label}</Typography>
                  </CardContent>
                </Card>
              </Grid>
            ))}
          </Grid>

          <Card sx={{ borderRadius: 2, mb: 2.5 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>
                判定明细（{components.length} 个组件）
              </Typography>
              <TableContainer>
                <Table size="small" aria-label="license-components">
                  <TableHead>
                    <TableRow>
                      <TableCell>组件</TableCell>
                      <TableCell>版本</TableCell>
                      <TableCell>许可证</TableCell>
                      <TableCell>结论</TableCell>
                      <TableCell>命中规则</TableCell>
                      <TableCell>义务 / 理由</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {components.map((row, index) => {
                      const style = ACTION_STYLE[row.action] || ACTION_STYLE.REVIEW
                      return (
                        <TableRow key={`${row.name}-${row.version}-${index}`}>
                          <TableCell>{row.name}</TableCell>
                          <TableCell>{row.version}</TableCell>
                          <TableCell>{row.license || '（未声明）'}</TableCell>
                          <TableCell>
                            <Chip size="small" label={style.label} sx={{ bgcolor: style.bg, color: style.color, fontSize: 11 }} />
                          </TableCell>
                          <TableCell>{row.matchedRule || '—'}</TableCell>
                          <TableCell sx={{ maxWidth: 420 }}>
                            <Typography variant="caption">{row.obligation || ''}</Typography>
                            <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary' }}>
                              {row.reason}
                            </Typography>
                          </TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </TableContainer>
            </CardContent>
          </Card>
        </>
      )}

      <Card sx={{ borderRadius: 2 }}>
        <CardContent>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, flexWrap: 'wrap', mb: 1 }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 600, flexGrow: 1 }}>
              策略配置（仅管理员）
            </Typography>
            <Button
              size="small" variant="outlined" aria-label="license-template"
              startIcon={<UploadFileIcon />} onClick={applyTemplate} disabled={busy || !policies}
              sx={{ textTransform: 'none', borderRadius: 6 }}
            >
              导入默认模板
            </Button>
            <Button
              size="small" variant="contained" aria-label="license-add"
              startIcon={<AddIcon />} onClick={() => setDialogOpen(true)} disabled={busy || !policies}
              sx={{ textTransform: 'none', borderRadius: 6 }}
            >
              新增规则
            </Button>
          </Box>

          {policyError ? (
            <Alert severity="info" sx={{ mt: 1 }} aria-label="license-policy-error">{policyError}</Alert>
          ) : !policies ? (
            <Box sx={{ display: 'flex', justifyContent: 'center', py: 3 }}><CircularProgress size={22} /></Box>
          ) : policies.length === 0 ? (
            <Alert severity="warning" sx={{ mt: 1 }}>
              尚未配置任何策略：此时所有组件都会被判为「需审查」。可点「导入默认模板」得到一套起点规则。
            </Alert>
          ) : (
            <TableContainer>
              <Table size="small" aria-label="license-policies">
                <TableHead>
                  <TableRow>
                    <TableCell>许可证</TableCell>
                    <TableCell>动作</TableCell>
                    <TableCell>义务说明</TableCell>
                    <TableCell>备注</TableCell>
                    <TableCell align="center">操作</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {policies.map((row) => {
                    const style = ACTION_STYLE[row.action] || ACTION_STYLE.REVIEW
                    return (
                      <TableRow key={row.licenseId}>
                        <TableCell>{row.licenseId}</TableCell>
                        <TableCell>
                          <Chip size="small" label={style.label} sx={{ bgcolor: style.bg, color: style.color, fontSize: 11 }} />
                        </TableCell>
                        <TableCell sx={{ maxWidth: 380 }}>{row.obligation || '—'}</TableCell>
                        <TableCell>{row.note || '—'}</TableCell>
                        <TableCell align="center">
                          <IconButton
                            size="small" aria-label={`license-delete-${row.licenseId}`}
                            onClick={() => removePolicy(row.licenseId)} disabled={busy}
                          >
                            <DeleteIcon fontSize="small" />
                          </IconButton>
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </TableContainer>
          )}
        </CardContent>
      </Card>

      <Dialog open={dialogOpen} onClose={() => setDialogOpen(false)} fullWidth maxWidth="sm">
        <DialogTitle>新增 / 覆盖许可证规则</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 2 }}>
          <TextField
            size="small" label="许可证 ID（SPDX，如 MIT；* 为兜底）" value={draft.licenseId}
            aria-label="license-form-id" onChange={(e) => setDraft({ ...draft, licenseId: e.target.value })}
          />
          <TextField
            select size="small" label="动作" value={draft.action} aria-label="license-form-action"
            onChange={(e) => setDraft({ ...draft, action: e.target.value })}
          >
            <MenuItem value="ALLOW">通过（ALLOW）</MenuItem>
            <MenuItem value="REVIEW">需审查（REVIEW）</MenuItem>
            <MenuItem value="DENY">拒绝（DENY）</MenuItem>
          </TextField>
          <TextField
            size="small" multiline minRows={2}
            label={needsObligation ? '义务 / 理由（拒绝必填）' : '义务说明（可选）'}
            value={draft.obligation} aria-label="license-form-obligation"
            onChange={(e) => setDraft({ ...draft, obligation: e.target.value })}
            helperText={needsObligation ? '拒绝必须能说明原因，否则用户无法申诉也无法整改' : '例如：保留版权与许可证文本'}
          />
          <TextField
            size="small" label="备注（可选）" value={draft.note} aria-label="license-form-note"
            onChange={(e) => setDraft({ ...draft, note: e.target.value })}
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDialogOpen(false)} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            variant="contained" onClick={savePolicy}
            disabled={busy || !draft.licenseId.trim() || (needsObligation && !draft.obligation.trim())}
            sx={{ textTransform: 'none' }}
          >
            保存
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}
