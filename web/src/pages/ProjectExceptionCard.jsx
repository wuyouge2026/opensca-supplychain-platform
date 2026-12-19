import React, { useEffect, useState } from 'react'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Alert from '@mui/material/Alert'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import TextField from '@mui/material/TextField'
import MenuItem from '@mui/material/MenuItem'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import { formatDateTime } from '../utils'
import { usePermissions } from '../hooks/usePermissions'
import {
  fetchProjectExceptions,
  createProjectException,
  revokeProjectException,
  EXCEPTION_STATUS_META,
  RISK_LEVEL_LABELS,
} from '../api/exceptions'

/**
 * 例外审批卡片（2026-12-19 P2-b）。
 *
 * 高风险不可修时的风险接受：原因 / 补偿措施 / 审批人 / 有效期 / 到期复核。
 * 权限口径：列表对所有可访问项目的登录用户开放；创建与撤销按钮仅 ADMIN 可见
 * （usePermissions().isAdmin——后端 AdminGuard 是权威判定，前端只是不渲染会 403 的按钮）。
 * 状态 chip：ACTIVE 绿 / EXPIRED 灰 / REVOKED 红。
 */
export default function ProjectExceptionCard({ projectId }) {
  const { isAdmin } = usePermissions()
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [form, setForm] = useState({
    findingId: '',
    riskLevel: 'high',
    reason: '',
    compensation: '',
    approver: '',
    validUntil: '',
  })
  const [formError, setFormError] = useState('')
  const [creating, setCreating] = useState(false)
  const [revokingId, setRevokingId] = useState(null)

  const load = () => {
    setLoading(true)
    setError('')
    fetchProjectExceptions(projectId)
      .then((result) => setData(result))
      .catch((err) => setError(err.message || '例外审批加载失败'))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    let mounted = true
    setLoading(true)
    fetchProjectExceptions(projectId)
      .then((result) => { if (mounted) setData(result) })
      .catch((err) => { if (mounted) setError(err.message || '例外审批加载失败') })
      .finally(() => { if (mounted) setLoading(false) })
    return () => { mounted = false }
  }, [projectId])

  const submitCreate = async () => {
    if (!form.riskLevel || !form.reason.trim() || !form.compensation.trim()
      || !form.approver.trim() || !form.validUntil) {
      setFormError('原因/补偿措施/审批人/有效期均为必填')
      return
    }
    setCreating(true)
    setFormError('')
    try {
      await createProjectException(projectId, {
        findingId: form.findingId ? Number(form.findingId) : null,
        riskLevel: form.riskLevel,
        reason: form.reason.trim(),
        compensation: form.compensation.trim(),
        approver: form.approver.trim(),
        validUntil: form.validUntil,
      })
      setCreateOpen(false)
      setForm({ findingId: '', riskLevel: 'high', reason: '', compensation: '', approver: '', validUntil: '' })
      load()
    } catch (err) {
      setFormError(err.message || '创建失败')
    } finally {
      setCreating(false)
    }
  }

  const submitRevoke = async (exceptionId) => {
    setRevokingId(exceptionId)
    setNotice('')
    try {
      await revokeProjectException(projectId, exceptionId)
      load()
    } catch (err) {
      setNotice(err.message || '撤销失败')
    } finally {
      setRevokingId(null)
    }
  }

  if (loading && !data) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', py: 3 }} data-testid="exception-loading">
        <CircularProgress size={28} />
      </Box>
    )
  }
  if (error) {
    return <Alert severity="error" sx={{ mt: 1 }} data-testid="exception-error">{error}</Alert>
  }
  const items = Array.isArray(data?.items) ? data.items : []

  return (
    <Box data-testid="exception-card">
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
          例外审批（高风险不可修时的风险接受；到期在读列表时自动复核）
        </Typography>
        {isAdmin && (
          <Button size="small" variant="outlined" sx={{ textTransform: 'none' }}
            data-testid="exception-create-open"
            onClick={() => { setCreateOpen(true); setFormError('') }}>
            新建例外
          </Button>
        )}
      </Box>
      {notice && (
        <Alert severity="warning" sx={{ mb: 1 }} onClose={() => setNotice('')} data-testid="exception-notice">
          {notice}
        </Alert>
      )}
      {items.length === 0 ? (
        <Typography variant="body2" sx={{ color: 'text.secondary', py: 1 }}>
          暂无例外
        </Typography>
      ) : (
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
          {items.map((item) => {
            const meta = EXCEPTION_STATUS_META[item.status] || EXCEPTION_STATUS_META.EXPIRED
            return (
              <Box key={item.id}
                sx={{ border: '1px solid', borderColor: 'divider', borderRadius: 1, p: 1.5 }}
                data-testid={`exception-item-${item.id}`}>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                  <Chip size="small" color={meta.color} label={meta.label}
                    data-testid={`exception-status-chip-${item.id}`} />
                  <Chip size="small" variant="outlined"
                    label={`${RISK_LEVEL_LABELS[item.riskLevel] || item.riskLevel}风险`} />
                  {item.findingId && (
                    <Chip size="small" variant="outlined" label={`发现 #${item.findingId}`} />
                  )}
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    审批人: {item.approver}
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                    有效期至 {item.validUntil}
                  </Typography>
                  {isAdmin && item.status === 'ACTIVE' && (
                    <Button size="small" color="error" sx={{ ml: 'auto', textTransform: 'none' }}
                      disabled={revokingId === item.id}
                      data-testid={`exception-revoke-${item.id}`}
                      onClick={() => submitRevoke(item.id)}>
                      {revokingId === item.id ? '撤销中…' : '撤销'}
                    </Button>
                  )}
                </Box>
                <Typography variant="body2" sx={{ mt: 0.5 }}>
                  原因: {item.reason}
                </Typography>
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                  补偿措施: {item.compensation}
                </Typography>
                <Typography variant="caption" sx={{ display: 'block', color: 'text.disabled' }}>
                  登记人 {item.createdBy} · {formatDateTime(item.createdAt)}
                </Typography>
              </Box>
            )
          })}
        </Box>
      )}
      <Dialog open={createOpen} onClose={() => !creating && setCreateOpen(false)} maxWidth="xs" fullWidth>
        <DialogTitle>新建例外审批</DialogTitle>
        <DialogContent>
          {formError && (
            <Alert severity="error" sx={{ mb: 2 }} data-testid="exception-create-error">{formError}</Alert>
          )}
          <TextField
            fullWidth label="关联发现 ID（可空 = 项目级例外）" size="small" sx={{ mt: 1, mb: 2 }}
            type="number" value={form.findingId}
            onChange={(e) => setForm({ ...form, findingId: e.target.value })}
            inputProps={{ 'data-testid': 'exception-finding-input' }}
          />
          <TextField
            select fullWidth label="风险等级" size="small" sx={{ mb: 2 }}
            value={form.riskLevel}
            onChange={(e) => setForm({ ...form, riskLevel: e.target.value })}
            inputProps={{ 'data-testid': 'exception-risk-select' }}
          >
            {['critical', 'high', 'medium', 'low'].map((level) => (
              <MenuItem key={level} value={level}>
                {RISK_LEVEL_LABELS[level] || level}
              </MenuItem>
            ))}
          </TextField>
          <TextField
            fullWidth label="例外原因（必填）" size="small" multiline minRows={2} sx={{ mb: 2 }}
            value={form.reason}
            onChange={(e) => setForm({ ...form, reason: e.target.value })}
            inputProps={{ 'data-testid': 'exception-reason-input' }}
          />
          <TextField
            fullWidth label="补偿措施（必填）" size="small" multiline minRows={2} sx={{ mb: 2 }}
            value={form.compensation}
            onChange={(e) => setForm({ ...form, compensation: e.target.value })}
            inputProps={{ 'data-testid': 'exception-compensation-input' }}
          />
          <TextField
            fullWidth label="审批人（必填）" size="small" sx={{ mb: 2 }}
            value={form.approver}
            onChange={(e) => setForm({ ...form, approver: e.target.value })}
            inputProps={{ 'data-testid': 'exception-approver-input' }}
          />
          <TextField
            fullWidth label="有效期至（含当日，必填）" size="small" type="date" sx={{ mb: 1 }}
            value={form.validUntil}
            onChange={(e) => setForm({ ...form, validUntil: e.target.value })}
            InputLabelProps={{ shrink: true }}
            inputProps={{ 'data-testid': 'exception-validuntil-input' }}
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setCreateOpen(false)} disabled={creating}>取消</Button>
          <Button variant="contained" disabled={creating} data-testid="exception-create-submit"
            onClick={submitCreate}>
            {creating ? '创建中…' : '确认创建'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}
