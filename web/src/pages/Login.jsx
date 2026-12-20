import React, { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import TextField from '@mui/material/TextField'
import Button from '@mui/material/Button'
import Alert from '@mui/material/Alert'
import Avatar from '@mui/material/Avatar'
import SecurityIcon from '@mui/icons-material/Security'
import { login as loginApi } from '../api/client'
import { rolesOf, isPortalOf } from '../access/identity'

export default function Login({ onLoginSuccess }) {
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  const handleLogin = async () => {
    if (!username || !password) {
      setError('请输入用户名和密码')
      return
    }
    setLoading(true)
    setError('')

    try {
      const data = await loginApi(username, password)
      const user = data.user || data
      // C5 / R20-R24：登录响应同时带 `role`（主角色，仅展示）与 `roles`（角色集合，判权用）。
      // 缓存必须把集合一起写下：刷新后导航栏/客户门据此判管理员，不再靠主角色猜。
      // 旧后端只回单值 `role` 时由 rolesOf 落成集合——写空集合会让「集合优先」的回退规则失效。
      const roles = rolesOf(user)
      const stored = {
        username: user.username || username,
        role: user.role || '',
        displayName: user.displayName || user.username || username,
      }
      if (roles.length > 0) stored.roles = roles
      // A-09 首登强制改密：引导期账号首次登录后必须先去改密页（后端也会封锁其余接口）
      if (user.mustChangePassword) stored.mustChangePassword = true
      localStorage.setItem('user', JSON.stringify(stored))
      onLoginSuccess?.(data.token || '')
      // 客户门户账号直接进入只读门户；引导期账号先强制改密
      const target = isPortalOf(user)
        ? '/portal'
        : (user.mustChangePassword ? '/change-password' : '/')
      navigate(target, { replace: true })
    } catch (err) {
      setError(err.message || '登录失败，请检查凭据')
    } finally {
      setLoading(false)
    }
  }

  return (
    <Box sx={{
      minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center',
      bgcolor: '#f5f7fa', backgroundImage: 'radial-gradient(circle at 20% 50%, rgba(22,119,255,0.03) 0%, transparent 50%)',
    }}>
      <Card sx={{ width: 400, borderRadius: 3, boxShadow: '0 8px 32px rgba(0,0,0,0.08)' }}>
        <CardContent sx={{ p: 4 }}>
          <Box sx={{ textAlign: 'center', mb: 3 }}>
            <Avatar sx={{ mx: 'auto', mb: 1.5, width: 56, height: 56, bgcolor: 'var(--os-accent)' }}>
              <SecurityIcon sx={{ fontSize: 28 }} />
            </Avatar>
            <Typography variant="h4" sx={{ fontWeight: 700, color: 'var(--os-accent)', letterSpacing: '-0.02em' }}>
              OpenSCA
            </Typography>
            <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.3 }}>
              供应链安全评估平台
            </Typography>
          </Box>

          {error && <Alert severity="error" sx={{ mb: 2, borderRadius: 2 }}>{error}</Alert>}

          <TextField
            fullWidth size="small" label="用户名" value={username}
            onChange={(e) => setUsername(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleLogin()}
            sx={{ mb: 2, '& .MuiOutlinedInput-root': { borderRadius: 2 } }}
          />
          <TextField
            fullWidth size="small" label="密码" type="password" value={password}
            onChange={(e) => setPassword(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleLogin()}
            sx={{ mb: 3, '& .MuiOutlinedInput-root': { borderRadius: 2 } }}
          />
          <Button
            fullWidth variant="contained" size="large" disabled={loading}
            onClick={handleLogin}
            sx={{ borderRadius: 2, textTransform: 'none', py: 1.2, fontSize: 15, fontWeight: 600 }}
          >
            {loading ? '登录中...' : '登录'}
          </Button>

        </CardContent>
      </Card>
    </Box>
  )
}
