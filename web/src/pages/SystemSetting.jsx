import React, { useCallback, useEffect, useState } from 'react'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Grid from '@mui/material/Grid'
import TextField from '@mui/material/TextField'
import Button from '@mui/material/Button'
import Switch from '@mui/material/Switch'
import FormControlLabel from '@mui/material/FormControlLabel'
import Chip from '@mui/material/Chip'
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import MenuItem from '@mui/material/MenuItem'
import SaveIcon from '@mui/icons-material/Save'
import { getSystemSettings, updateSystemSettings, listUsers, createUser, updateUser } from '../api/client'
import { formatDateTime } from '../utils'

const ROLE_LABEL = { ADMIN: '管理员', USER: '业务用户' }

const EMPTY_NEW_USER = { username: '', password: '', displayName: '', role: 'USER' }

/**
 * 系统设置：真实系统配置 + 用户管理。
 *
 * 改动前这两张卡都是写死的假数据（假用户列表、假 JWT 密钥、点了没反应的按钮）。
 * 现在分别对接 /system/settings 与 /system/users（均仅管理员可访问）。
 */
export default function SystemSetting() {
  const [settings, setSettings] = useState({ token_hours: 24, audit_log_enabled: true, jwtSecretConfigured: false })
  const [settingsLoading, setSettingsLoading] = useState(true)
  const [settingsError, setSettingsError] = useState('')
  const [saving, setSaving] = useState(false)
  const [notice, setNotice] = useState('')

  const [users, setUsers] = useState([])
  const [usersLoading, setUsersLoading] = useState(true)
  const [usersError, setUsersError] = useState('')
  const [usersOpen, setUsersOpen] = useState(false)
  const [newUser, setNewUser] = useState(EMPTY_NEW_USER)
  const [userFormError, setUserFormError] = useState('')
  const [userSubmitting, setUserSubmitting] = useState(false)

  const loadSettings = useCallback(async () => {
    setSettingsLoading(true)
    try {
      const data = await getSystemSettings()
      setSettings({
        token_hours: data?.token_hours ?? 24,
        audit_log_enabled: data?.audit_log_enabled ?? true,
        jwtSecretConfigured: Boolean(data?.jwtSecretConfigured),
      })
      setSettingsError('')
    } catch (err) {
      setSettingsError(err.message || '系统配置加载失败')
    } finally {
      setSettingsLoading(false)
    }
  }, [])

  const loadUsers = useCallback(async () => {
    setUsersLoading(true)
    try {
      const data = await listUsers()
      setUsers(data || [])
      setUsersError('')
    } catch (err) {
      setUsersError(err.message || '用户列表加载失败')
    } finally {
      setUsersLoading(false)
    }
  }, [])

  useEffect(() => {
    loadSettings()
    loadUsers()
  }, [loadSettings, loadUsers])

  const handleSave = async () => {
    setSaving(true)
    setNotice('')
    setSettingsError('')
    try {
      const updated = await updateSystemSettings({
        token_hours: Number(settings.token_hours),
        audit_log_enabled: Boolean(settings.audit_log_enabled),
      })
      setSettings((prev) => ({ ...prev, ...updated }))
      setNotice('系统配置已保存（新登录的 Token 有效期即时生效）')
    } catch (err) {
      setSettingsError(err.message || '保存失败，请稍后重试')
    } finally {
      setSaving(false)
    }
  }

  const handleCreateUser = async () => {
    const username = newUser.username.trim()
    if (!username) {
      setUserFormError('请输入用户名')
      return
    }
    if ((newUser.password || '').length < 8) {
      setUserFormError('口令至少 8 位')
      return
    }
    setUserSubmitting(true)
    setUserFormError('')
    try {
      await createUser({
        username,
        password: newUser.password,
        displayName: newUser.displayName.trim(),
        role: newUser.role,
      })
      setNewUser(EMPTY_NEW_USER)
      setNotice(`用户「${username}」已创建`)
      await loadUsers()
    } catch (err) {
      setUserFormError(err.message || '创建用户失败')
    } finally {
      setUserSubmitting(false)
    }
  }

  const toggleUserEnabled = async (user) => {
    setUsersError('')
    try {
      await updateUser(user.id, { enabled: !user.enabled })
      setNotice(`用户「${user.username}」已${user.enabled ? '停用' : '启用'}`)
      await loadUsers()
    } catch (err) {
      setUsersError(err.message || '更新用户状态失败')
    }
  }

  const resetPassword = async (user) => {
    const input = window.prompt(`为用户「${user.username}」设置新口令（至少 8 位）`)
    if (!input) return
    if (input.length < 8) {
      setUsersError('口令至少 8 位')
      return
    }
    setUsersError('')
    try {
      await updateUser(user.id, { password: input })
      setNotice(`用户「${user.username}」的口令已重置`)
    } catch (err) {
      setUsersError(err.message || '重置口令失败')
    }
  }

  return (
    <Box>
      <Typography variant="h4" sx={{ fontWeight: 600, mb: 2.5 }}>系统设置</Typography>

      {notice && <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>}

      <Grid container spacing={2.5}>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="h6" sx={{ fontWeight: 600, mb: 2, fontSize: 16 }}>用户管理</Typography>
              {usersLoading ? (
                <Box sx={{ display: 'flex', justifyContent: 'center', py: 3 }}><CircularProgress size={22} /></Box>
              ) : usersError ? (
                <Alert severity="error">{usersError}</Alert>
              ) : users.length === 0 ? (
                <Typography variant="body2" sx={{ color: 'text.secondary', py: 2 }}>暂无用户</Typography>
              ) : (
                users.slice(0, 5).map((u, i) => (
                  <Box key={u.id} sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', py: 1, borderBottom: i < Math.min(users.length, 5) - 1 ? '1px solid #f0f0f0' : 'none' }}>
                    <Box>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>{u.username}</Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{ROLE_LABEL[u.role] || u.role}</Typography>
                    </Box>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                      <Chip
                        label={u.enabled ? '启用' : '停用'}
                        size="small"
                        sx={{ bgcolor: u.enabled ? '#f6ffed' : '#fff1f0', color: u.enabled ? '#52C41A' : '#F5222D', fontSize: 10 }}
                      />
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{formatDateTime(u.createdAt)}</Typography>
                    </Box>
                  </Box>
                ))
              )}
              <Button
                variant="outlined"
                size="small"
                aria-label="user-manage-open"
                onClick={() => { setUserFormError(''); setUsersOpen(true); loadUsers() }}
                sx={{ mt: 2, textTransform: 'none', borderRadius: 6 }}
              >
                管理用户
              </Button>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="h6" sx={{ fontWeight: 600, mb: 2, fontSize: 16 }}>系统配置</Typography>
              {settingsLoading ? (
                <Box sx={{ display: 'flex', justifyContent: 'center', py: 3 }}><CircularProgress size={22} /></Box>
              ) : (
                <>
                  {settingsError && <Alert severity="error" sx={{ mb: 2 }}>{settingsError}</Alert>}
                  <Grid container spacing={2}>
                    <Grid item xs={12}>
                      <TextField
                        fullWidth size="small" label="JWT 密钥" value="********" type="password" disabled
                        helperText={settings.jwtSecretConfigured
                          ? '由部署方通过 OPENSCA_JWT_SECRET 注入，不可在页面修改'
                          : '尚未配置 JWT 密钥，服务端会拒绝启动'}
                      />
                    </Grid>
                    <Grid item xs={12}>
                      <TextField
                        fullWidth size="small" type="number" label="Token 有效期"
                        value={settings.token_hours}
                        onChange={(e) => setSettings({ ...settings, token_hours: e.target.value })}
                        InputProps={{ endAdornment: <Typography variant="caption">小时</Typography> }}
                        helperText="1-720 小时；对新登录签发的 Token 生效"
                      />
                    </Grid>
                    <Grid item xs={12}>
                      <FormControlLabel
                        control={(
                          <Switch
                            checked={Boolean(settings.audit_log_enabled)}
                            onChange={(e) => setSettings({ ...settings, audit_log_enabled: e.target.checked })}
                          />
                        )}
                        label="启用审计日志"
                      />
                    </Grid>
                    <Grid item xs={12}>
                      <Button
                        variant="contained"
                        startIcon={<SaveIcon />}
                        aria-label="settings-save"
                        onClick={handleSave}
                        disabled={saving}
                        sx={{ textTransform: 'none', borderRadius: 6 }}
                      >
                        {saving ? '保存中…' : '保存配置'}
                      </Button>
                    </Grid>
                  </Grid>
                </>
              )}
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* 用户管理：新建 / 启用停用 / 重置口令；不能改自己（服务端拦住） */}
      <Dialog open={usersOpen} onClose={() => !userSubmitting && setUsersOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>用户管理</DialogTitle>
        <DialogContent>
          {userFormError && <Alert severity="error" sx={{ mb: 2 }}>{userFormError}</Alert>}
          <TableContainer>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>用户名</TableCell>
                  <TableCell>显示名</TableCell>
                  <TableCell>角色</TableCell>
                  <TableCell>状态</TableCell>
                  <TableCell align="center">操作</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {users.map((u) => (
                  <TableRow key={u.id}>
                    <TableCell>{u.username}</TableCell>
                    <TableCell>{u.displayName}</TableCell>
                    <TableCell>{ROLE_LABEL[u.role] || u.role}</TableCell>
                    <TableCell>
                      <Chip
                        label={u.enabled ? '启用' : '停用'}
                        size="small"
                        sx={{ bgcolor: u.enabled ? '#f6ffed' : '#fff1f0', color: u.enabled ? '#52C41A' : '#F5222D', fontSize: 11 }}
                      />
                    </TableCell>
                    <TableCell align="center">
                      <Button size="small" aria-label={`user-toggle-${u.id}`} onClick={() => toggleUserEnabled(u)} sx={{ textTransform: 'none' }}>
                        {u.enabled ? '停用' : '启用'}
                      </Button>
                      <Button size="small" aria-label={`user-reset-${u.id}`} onClick={() => resetPassword(u)} sx={{ textTransform: 'none' }}>重置口令</Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>

          <Typography variant="subtitle2" sx={{ mt: 3, mb: 1, fontWeight: 600 }}>新建用户</Typography>
          <Grid container spacing={2}>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth size="small" label="用户名"
                value={newUser.username}
                onChange={(e) => setNewUser({ ...newUser, username: e.target.value })}
              />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth size="small" label="初始口令" type="password"
                value={newUser.password}
                onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
              />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth size="small" label="显示名"
                value={newUser.displayName}
                onChange={(e) => setNewUser({ ...newUser, displayName: e.target.value })}
              />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth select size="small" label="角色"
                value={newUser.role}
                onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}
              >
                <MenuItem value="USER">业务用户</MenuItem>
                <MenuItem value="ADMIN">管理员</MenuItem>
              </TextField>
            </Grid>
          </Grid>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setUsersOpen(false)} disabled={userSubmitting} sx={{ textTransform: 'none' }}>关闭</Button>
          <Button
            variant="contained"
            aria-label="user-create-submit"
            onClick={handleCreateUser}
            disabled={userSubmitting}
            sx={{ textTransform: 'none', borderRadius: 2 }}
          >
            {userSubmitting ? '创建中…' : '创建用户'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}