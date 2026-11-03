import React, { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Typography from '@mui/material/Typography'
import TextField from '@mui/material/TextField'
import Button from '@mui/material/Button'
import Alert from '@mui/material/Alert'
import { changePassword } from '../api/client'

/**
 * A-09：首登强制改密页。
 *
 * 背景：DataInitializer 首次播入的管理员口令来自部署方注入，供应者天然知道该口令。
 * 引导期账号 mustChangePassword=true 时登录后强制进入本页，改密成功才能进入系统
 * （供应者手里的初始口令在首登后立即失效）。
 */
export default function ChangePassword() {
  const navigate = useNavigate()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  const handleSubmit = async () => {
    setError('')
    if (!current || !next || !confirm) {
      setError('请填写全部字段')
      return
    }
    if (next.length < 10) {
      setError('新口令长度至少 10 位')
      return
    }
    if (next !== confirm) {
      setError('两次输入的新口令不一致')
      return
    }
    setLoading(true)
    try {
      const data = await changePassword(current, next)
      // 服务端签发新会话令牌，替换本地凭据后放行（存储键与 client.TOKEN_KEY 一致）
      if (data?.token) {
        localStorage.setItem('token', data.token)
        window.dispatchEvent(new CustomEvent('auth:token-updated', { detail: data.token }))
      }
      const raw = localStorage.getItem('user')
      if (raw) {
        try {
          const user = JSON.parse(raw)
          user.mustChangePassword = false
          localStorage.setItem('user', JSON.stringify(user))
        } catch { /* 本地缓存损坏不影响放行 */ }
      }
      navigate('/', { replace: true })
    } catch (err) {
      setError(err.message || '修改失败，请重试')
    } finally {
      setLoading(false)
    }
  }

  return (
    <Box sx={{ display: 'flex', justifyContent: 'center', alignItems: 'center', minHeight: '80vh' }}>
      <Card sx={{ width: 420, borderRadius: 2 }}>
        <CardContent sx={{ p: 4 }}>
          <Typography variant="h6" sx={{ fontWeight: 600, mb: 0.5 }}>修改初始口令</Typography>
          <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2.5 }}>
            当前账号由部署方初始化，为安全起见请立即设置您自己的口令（至少 10 位）。
          </Typography>
          {error ? <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert> : null}
          <TextField fullWidth size="small" type="password" label="当前口令" margin="dense"
            value={current} onChange={(e) => setCurrent(e.target.value)}
            inputProps={{ 'aria-label': 'current-password' }} />
          <TextField fullWidth size="small" type="password" label="新口令（至少 10 位）" margin="dense"
            value={next} onChange={(e) => setNext(e.target.value)}
            inputProps={{ 'aria-label': 'new-password' }} />
          <TextField fullWidth size="small" type="password" label="确认新口令" margin="dense"
            value={confirm} onChange={(e) => setConfirm(e.target.value)}
            inputProps={{ 'aria-label': 'confirm-password' }} />
          <Button fullWidth variant="contained" sx={{ mt: 2.5, textTransform: 'none' }}
            disabled={loading} onClick={handleSubmit} aria-label="submit-password-change">
            {loading ? '提交中...' : '确认修改并进入系统'}
          </Button>
        </CardContent>
      </Card>
    </Box>
  )
}
