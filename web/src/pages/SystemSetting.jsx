import React, { useCallback, useEffect, useRef, useState } from 'react'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Grid from '@mui/material/Grid'
import TextField from '@mui/material/TextField'
import Button from '@mui/material/Button'
import Switch from '@mui/material/Switch'
import Checkbox from '@mui/material/Checkbox'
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
import Tabs from '@mui/material/Tabs'
import Tab from '@mui/material/Tab'
import Select from '@mui/material/Select'
import MenuItem from '@mui/material/MenuItem'
import FormControl from '@mui/material/FormControl'
import InputLabel from '@mui/material/InputLabel'
import Tooltip from '@mui/material/Tooltip'
import SaveIcon from '@mui/icons-material/Save'
import { getSystemSettings, updateSystemSettings, listUsers, createUser, updateUser, getLibpackInfo, getRulehubStatus, triggerRulehubUpdate, fetchCustomers } from '../api/client'
import { formatBytes, formatDateTime } from '../utils'
import { storedIdentity } from '../access/identity'
import { RULE_UPDATE_INFO } from '../constants/toolOps'

const ROLE_LABEL = { ADMIN: '管理员', USER: '业务用户', CUSTOMER: '客户用户' }
const ROLE_CODES = ['ADMIN', 'USER', 'CUSTOMER']

const EMPTY_NEW_USER = { username: '', password: '', displayName: '', roles: ['USER'] }

/** 列表行 → 角色数组：新后端下发 roles；旧响应只有 role 时按单值兜底（与 R20 同口径）。 */
function rolesOfUser(user) {
  if (Array.isArray(user?.roles) && user.roles.length > 0) return user.roles
  return user?.role ? [user.role] : []
}

/** 多选开关：返回新数组，避免就地改 state。 */
function toggleRole(roles, role) {
  return roles.includes(role) ? roles.filter((item) => item !== role) : [...roles, role]
}

// ============================================================
// 5 项供应链安全能力的规则库 / 特征库更新方式
// （归入「在线更新」与「离线更新」两种模式）
// ============================================================


const TAB_STYLE = { textTransform: 'none', fontWeight: 600, minHeight: 40 }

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

  // 编辑角色：预勾选当前集合；自己的行控件禁用（P1，服务端同样会拒）
  const [roleEditUser, setRoleEditUser] = useState(null)
  const [editRoles, setEditRoles] = useState([])
  const [roleFormError, setRoleFormError] = useState('')
  const [roleSubmitting, setRoleSubmitting] = useState(false)
  const currentUsername = storedIdentity().username
  const isSelf = (user) => Boolean(currentUsername) && user?.username === currentUsername

  // 客户绑定：客户列表来自 GET /customers（本租户）；绑定/解绑走 POST/PUT /system/users 的
  // customerId / clearCustomer 字段（二者同时设置会被后端 400，前端按操作拆开，永不混传）
  const [customers, setCustomers] = useState([])
  const [customersError, setCustomersError] = useState('')
  const [newUserCustomer, setNewUserCustomer] = useState('')
  const [bindingEditUser, setBindingEditUser] = useState(null)
  const [bindingCustomerId, setBindingCustomerId] = useState('')
  const [bindingFormError, setBindingFormError] = useState('')
  const [bindingSubmitting, setBindingSubmitting] = useState(false)

  const [libpack, setLibpack] = useState(null)
  const [libpackLoading, setLibpackLoading] = useState(true)
  const [libpackError, setLibpackError] = useState('')
  const [updateTab, setUpdateTab] = useState(0)

  // 规则库/特征库中心（RuleHub）状态与人工在线更新
  const [rulehub, setRulehub] = useState(null)
  const [rulehubError, setRulehubError] = useState('')
  const [rulehubUpdating, setRulehubUpdating] = useState(false)
  const [rulehubNotice, setRulehubNotice] = useState(null)
  const pollRef = useRef(null)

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

  const loadCustomers = useCallback(async () => {
    try {
      const data = await fetchCustomers()
      setCustomers(data || [])
      setCustomersError('')
    } catch (err) {
      // 客户列表失败不拦住用户管理：绑定是可选能力，下拉只留"不绑定"并提示原因
      setCustomers([])
      setCustomersError(err.message || '客户列表加载失败')
    }
  }, [])

  const loadLibpack = useCallback(async () => {
    setLibpackLoading(true)
    try {
      const data = await getLibpackInfo()
      setLibpack(data || null)
      setLibpackError('')
    } catch (err) {
      setLibpackError(err.message || '规则库版本加载失败')
    } finally {
      setLibpackLoading(false)
    }
  }, [])

  const loadRulehubStatus = useCallback(async () => {
    try {
      const data = await getRulehubStatus()
      setRulehub(data || null)
      setRulehubError('')
    } catch (err) {
      setRulehubError(err.message || '规则库中心状态加载失败')
    }
  }, [])

  useEffect(() => {
    loadSettings()
    loadUsers()
    loadCustomers()
    loadLibpack()
    loadRulehubStatus()
  }, [loadSettings, loadUsers, loadCustomers, loadLibpack, loadRulehubStatus])

  // ── 人工触发在线更新：异步执行 + 轮询结果 ──────────────
  const stopPolling = useCallback(() => {
    if (pollRef.current) {
      clearInterval(pollRef.current)
      pollRef.current = null
    }
  }, [])

  useEffect(() => () => stopPolling(), [stopPolling])

  const startPolling = useCallback(() => {
    stopPolling()
    pollRef.current = setInterval(async () => {
      try {
        const data = await getRulehubStatus()
        setRulehub(data || null)
        const st = data?.scanner?.updateState?.status
        if (st && st !== 'running') {
          stopPolling()
          setRulehubUpdating(false)
          if (st === 'done') {
            const ch = data?.scanner?.updateState?.channelResults || []
            const updated = ch.filter((c) => c.action === 'updated').length
            setRulehubNotice({
              severity: 'success',
              text: `在线更新完成：${updated} 个通道有更新，共检查 ${ch.length} 个通道`,
            })
          } else if (st === 'failed') {
            setRulehubNotice({
              severity: 'error',
              text: `在线更新失败：${data?.scanner?.updateState?.reason || '未知原因'}`,
            })
          } else {
            setRulehubNotice({ severity: 'warning', text: '更新任务中断，可重新触发' })
          }
        }
      } catch {
        /* 单次轮询失败静默重试 */
      }
    }, 3000)
  }, [stopPolling])

  const handleRulehubUpdate = async (channel) => {
    setRulehubUpdating(true)
    setRulehubNotice({
      severity: 'info',
      text: `正在触发在线更新（${channel || '全部通道'}）…`,
    })
    try {
      await triggerRulehubUpdate(channel ? [channel] : [])
      startPolling()
    } catch (err) {
      setRulehubUpdating(false)
      setRulehubNotice({
        severity: err.status === 409 ? 'warning' : 'error',
        text: err.message || '触发失败',
      })
    }
  }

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
    if (newUser.roles.length === 0) {
      // P3 的前端同口径拦截：后端也会 400，但先提示能少一次往返
      setUserFormError('至少选择一个角色（ADMIN / USER / CUSTOMER）')
      return
    }
    setUserSubmitting(true)
    setUserFormError('')
    try {
      const payload = {
        username,
        password: newUser.password,
        displayName: newUser.displayName.trim(),
        roles: newUser.roles,
      }
      // 绑定客户是可选的：只有明确选择了客户才带 customerId（空串 = 不绑定）
      if (newUserCustomer) payload.customerId = newUserCustomer
      await createUser(payload)
      setNewUser(EMPTY_NEW_USER)
      setNewUserCustomer('')
      setNotice(`用户「${username}」已创建`)
      await loadUsers()
    } catch (err) {
      setUserFormError(err.message || '创建用户失败')
    } finally {
      setUserSubmitting(false)
    }
  }

  const openRoleEditor = (user) => {
    setRoleFormError('')
    setRoleEditUser(user)
    setEditRoles(rolesOfUser(user))
  }

  const handleSaveRoles = async () => {
    if (!roleEditUser) return
    if (isSelf(roleEditUser)) {
      setRoleFormError('不能修改自己的角色，请由其他管理员操作')
      return
    }
    if (editRoles.length === 0) {
      setRoleFormError('不能清空用户的角色，至少选择一个角色（ADMIN / USER / CUSTOMER）')
      return
    }
    setRoleSubmitting(true)
    setRoleFormError('')
    try {
      await updateUser(roleEditUser.id, { roles: editRoles })
      setNotice(`用户「${roleEditUser.username}」的角色已更新`)
      setRoleEditUser(null)
      await loadUsers()
    } catch (err) {
      // P2/P3/P4 的消息都是后端写好的用户可读文案，原样展示
      setRoleFormError(err.message || '更新角色失败')
    } finally {
      setRoleSubmitting(false)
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

  /** 按 id 从客户列表解析客户名（列表缺失时退回显示 id，避免空名字让人误以为没绑定）。 */
  const customerNameOf = (customerId) => {
    const found = customers.find((c) => String(c.id) === String(customerId))
    return found?.name || `客户 #${customerId}`
  }

  /** 打开绑定编辑：下拉预选当前绑定（未绑定 = 空串 = 「不绑定」）。 */
  const openBindingEditor = (user) => {
    setBindingFormError('')
    setBindingEditUser(user)
    setBindingCustomerId(user.customerId ?? '')
  }

  /** 改绑/绑定：只传 customerId（与 clearCustomer 互斥，由后端校验）。 */
  const handleSaveBinding = async () => {
    if (!bindingEditUser) return
    if (!bindingCustomerId) {
      // 下拉选"不绑定"也走显式解绑路径，语义与按钮一致
      await handleUnbindCustomer()
      return
    }
    setBindingSubmitting(true)
    setBindingFormError('')
    try {
      await updateUser(bindingEditUser.id, { customerId: bindingCustomerId })
      setNotice(`用户「${bindingEditUser.username}」的客户绑定已更新为「${customerNameOf(bindingCustomerId)}」`)
      setBindingEditUser(null)
      await loadUsers()
    } catch (err) {
      setBindingFormError(err.message || '更新客户绑定失败')
    } finally {
      setBindingSubmitting(false)
    }
  }

  /** 解绑：只传 clearCustomer: true（后端幂等；自解绑会被后端拒绝，前端先禁掉）。 */
  const handleUnbindCustomer = async () => {
    if (!bindingEditUser) return
    setBindingSubmitting(true)
    setBindingFormError('')
    try {
      await updateUser(bindingEditUser.id, { clearCustomer: true })
      setNotice(`用户「${bindingEditUser.username}」已解除客户绑定`)
      setBindingEditUser(null)
      await loadUsers()
    } catch (err) {
      setBindingFormError(err.message || '解绑客户失败')
    } finally {
      setBindingSubmitting(false)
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

      {rulehubNotice && (
        <Alert severity={rulehubNotice.severity} sx={{ mb: 2 }} onClose={() => setRulehubNotice(null)}>
          {rulehubNotice.text}
        </Alert>
      )}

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
                      <Box
                        data-testid={`user-card-roles-${u.id}`}
                        sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5, mt: 0.25 }}
                      >
                        {rolesOfUser(u).map((role) => (
                          <Chip
                            key={role}
                            label={ROLE_LABEL[role] || role}
                            size="small"
                            sx={{ height: 18, fontSize: 10, bgcolor: '#f0f5ff', color: 'var(--os-accent)' }}
                          />
                        ))}
                      </Box>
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

        {/* 规则库 / 特征库更新中心：在线更新 + 离线更新两种模式（仅管理员） */}
        <Grid item xs={12}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="h6" sx={{ fontWeight: 600, mb: 0.5, fontSize: 16 }}>规则库 / 特征库更新</Typography>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                平台全部扫描能力的规则库 / 特征库更新方式，按「在线更新」与「离线更新」两种模式归类；「更新结果」中已接入规则库中心（RuleHub）的能力实时展示同步状态与应用时间，未接入的能力展示最近一次人工更新记录。
              </Typography>

              <Tabs
                value={updateTab}
                onChange={(_, v) => setUpdateTab(v)}
                sx={{ mt: 1.5, mb: 1, borderBottom: '1px solid #f0f0f0' }}
              >
                <Tab label="在线更新" sx={TAB_STYLE} />
                <Tab label="离线更新" sx={TAB_STYLE} />
                <Tab label="更新结果" sx={TAB_STYLE} />
              </Tabs>

              {updateTab === 2 && (
                <Box sx={{ mb: 2, p: 1.5, bgcolor: '#fafafa', borderRadius: 1 }}>
                  {rulehubError ? (
                    <Alert severity="warning">{rulehubError}</Alert>
                  ) : !rulehub ? (
                    <Box sx={{ display: 'flex', justifyContent: 'center', py: 1 }}>
                      <CircularProgress size={18} />
                    </Box>
                  ) : (
                    <>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                          RuleHub 在线更新状态
                        </Typography>
                        {rulehub.scanner?.updateState?.status === 'running' && (
                          <>
                            <CircularProgress size={14} />
                            <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                              更新进行中…
                            </Typography>
                          </>
                        )}
                        {rulehub.scanner?.updateState?.status === 'done' && (
                          <Chip size="small" label="最近更新完成"
                            sx={{ bgcolor: '#f6ffed', color: '#52C41A', fontSize: 10 }} />
                        )}
                        {rulehub.scanner?.updateState?.status === 'failed' && (
                          <Chip size="small" color="error" label="最近更新失败" />
                        )}
                        {rulehub.scanner?.updateState?.status === 'interrupted' && (
                          <Chip size="small" color="warning" label="上次任务中断" />
                        )}
                        <Box sx={{ flex: 1 }} />
                        <Button
                          size="small"
                          variant="contained"
                          disabled={rulehubUpdating || rulehub.scanner?.updateState?.status === 'running'}
                          onClick={() => handleRulehubUpdate('')}
                        >
                          全部通道更新
                        </Button>
                      </Box>
                      <Box sx={{ display: 'flex', gap: 0.75, flexWrap: 'wrap', mt: 1 }}>
                        {(rulehub.scanner?.channels || []).map((c) => (
                          <Chip
                            key={c.name}
                            size="small"
                            label={`${c.name}：${c.upToDate ? '已同步' : (c.hubVersion ? '待更新' : '无版本')}`}
                            sx={c.hubVersion && c.upToDate
                              ? { bgcolor: '#f6ffed', color: '#52C41A', fontSize: 11 }
                              : c.hubVersion
                                ? { bgcolor: '#fff7e6', color: '#d48806', fontSize: 11 }
                                : { bgcolor: '#f5f5f5', color: '#8c8c8c', fontSize: 11 }}
                          />
                        ))}
                      </Box>
                      {rulehub.scanner?.updateState?.channelResults?.length > 0 && (
                        <Typography variant="caption" sx={{ display: 'block', mt: 0.75, color: 'text.secondary' }}>
                          最近结果：{rulehub.scanner.updateState.channelResults
                            .map((c) => `${c.channel}=${c.action}`).join('，')}
                          {rulehub.scanner.updateState.finished_at
                            && `（${rulehub.scanner.updateState.finished_at}）`}
                        </Typography>
                      )}
                      {rulehub.hubReachable === false && rulehub.error && (
                        <Typography variant="caption" sx={{ display: 'block', mt: 0.5, color: 'warning.main' }}>
                          规则库中心不可达：{rulehub.error}（本地状态与更新任务仍可用）
                        </Typography>
                      )}
                    </>
                  )}
                </Box>
              )}

              <TableContainer>
                <Table size="small" aria-label="rule-update-matrix">
                  <TableHead>
                    <TableRow>
                      <TableCell sx={{ minWidth: 150 }}>能力</TableCell>
                      <TableCell>规则 / 特征库</TableCell>
                      {updateTab === 0 ? (
                        <>
                          <TableCell sx={{ minWidth: 240 }}>在线更新机制</TableCell>
                          <TableCell>更新频率</TableCell>
                          <TableCell>操作指引</TableCell>
                          <TableCell sx={{ minWidth: 120 }}>操作</TableCell>
                        </>
                      ) : updateTab === 1 ? (
                        <>
                          <TableCell>离线更新包</TableCell>
                          <TableCell>获取方式</TableCell>
                          <TableCell>放置位置</TableCell>
                          <TableCell>生效方式</TableCell>
                        </>
                      ) : (
                        <>
                          <TableCell>版本</TableCell>
                          <TableCell>数据规模</TableCell>
                          <TableCell>更新时间</TableCell>
                          <TableCell>说明</TableCell>
                        </>
                      )}
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {RULE_UPDATE_INFO.map((r) => {
                      const row = updateTab === 0 ? r.online : (updateTab === 1 ? r.offline : r.result)
                      // 已接入 RuleHub 通道的能力：更新结果用实时数据（本地应用版本/时间）覆盖静态记录
                      const live = (updateTab === 2 && r.channel)
                        ? (rulehub?.scanner?.channels || []).find((c) => c.name === r.channel)
                        : null
                      const liveVersion = live?.localVersion || ''
                      const liveTime = live?.localAppliedAt || ''
                      const liveUpToDate = live ? Boolean(live.upToDate) : null
                      const chipLabel = live
                        ? (liveUpToDate ? '已同步' : (live.hubVersion ? '待更新' : '无版本'))
                        : (row.status === 'updated' ? '已更新' : '无需更新')
                      const chipSx = live
                        ? (liveUpToDate
                          ? { bgcolor: '#f6ffed', color: '#52C41A', fontSize: 10 }
                          : (live.hubVersion
                            ? { bgcolor: '#fff7e6', color: '#d48806', fontSize: 10 }
                            : { bgcolor: '#f5f5f5', color: '#595959', fontSize: 10 }))
                        : (row.status === 'updated'
                          ? { bgcolor: '#f6ffed', color: '#52C41A', fontSize: 10 }
                          : { bgcolor: '#f5f5f5', color: '#595959', fontSize: 10 })
                      return (
                        <TableRow key={r.key}>
                          <TableCell sx={{ fontWeight: 500 }}>{r.name}</TableCell>
                          <TableCell>{r.target}</TableCell>
                          {updateTab === 0 ? (
                            <>
                              <TableCell>{row.mechanism}</TableCell>
                              <TableCell>{row.freq}</TableCell>
                              <TableCell>
                                <Typography variant="body2">{row.action}</Typography>
                                {row.note && (
                                  <Typography variant="caption" sx={{ display: 'block', mt: 0.5, color: 'warning.main' }}>
                                    {row.note}
                                  </Typography>
                                )}
                              </TableCell>
                              <TableCell>
                                {r.channel ? (
                                  <Button
                                    size="small"
                                    variant="outlined"
                                    disabled={rulehubUpdating}
                                    onClick={() => handleRulehubUpdate(r.channel)}
                                  >
                                    {rulehubUpdating ? '更新中…' : '立即更新'}
                                  </Button>
                                ) : (
                                  <Typography variant="caption" sx={{ color: 'text.disabled' }}>
                                    按上方指引
                                  </Typography>
                                )}
                              </TableCell>
                            </>
                          ) : updateTab === 1 ? (
                            <>
                              <TableCell>{row.content}</TableCell>
                              <TableCell>{row.obtain}</TableCell>
                              <TableCell>{row.place}</TableCell>
                              <TableCell>
                                <Typography variant="body2">{row.effect}</Typography>
                                {row.note && (
                                  <Typography variant="caption" sx={{ display: 'block', mt: 0.5, color: 'warning.main' }}>
                                    {row.note}
                                  </Typography>
                                )}
                              </TableCell>
                            </>
                          ) : (
                            <>
                              <TableCell>
                                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                                  <Chip size="small" label={chipLabel} sx={chipSx} />
                                  <Typography variant="body2">
                                    {live ? (liveVersion || '—') : row.version}
                                  </Typography>
                                </Box>
                              </TableCell>
                              <TableCell>{row.scale}</TableCell>
                              <TableCell>
                                {live
                                  ? (liveTime || '—')
                                  : (
                                    <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                                      {row.updatedAt}
                                      <Typography variant="caption" sx={{ display: 'block', color: 'text.disabled' }}>
                                        （人工更新记录）
                                      </Typography>
                                    </Typography>
                                  )}
                              </TableCell>
                              <TableCell>
                                <Typography variant="caption" sx={{ display: 'block' }}>{row.note}</Typography>
                              </TableCell>
                            </>
                          )}
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </TableContainer>

              <Typography variant="subtitle2" sx={{ fontWeight: 600, mt: 3, mb: 0.5 }}>离线库包（libpack）生效状态</Typography>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                离线升级包应用后显示当前生效的版本；「实际文件」列是服务端在磁盘上的实测结果，与声明值不一致说明库包被手工替换过。
              </Typography>

              {libpackLoading ? (
                <Box sx={{ display: 'flex', justifyContent: 'center', py: 3 }}><CircularProgress size={22} /></Box>
              ) : libpackError ? (
                <Alert severity="error" sx={{ mt: 2 }}>{libpackError}</Alert>
              ) : !libpack ? (
                <Alert severity="info" sx={{ mt: 2 }}>暂无可用的库包信息。</Alert>
              ) : !libpack.exists ? (
                <Alert severity="info" sx={{ mt: 2 }}>
                  {libpack.message || '未安装离线库包'}
                  <Typography variant="caption" sx={{ display: 'block', mt: 0.5 }}>检查路径：{libpack.libpackRoot}</Typography>
                  {/* 「装了但没接上」是最常见的故障（悬空软链 / 清单名不符），页面要能直接看出原因 */}
                  {libpack.diagnosis?.isSymlink && (
                    <Typography variant="caption" sx={{ display: 'block', mt: 0.5 }}>
                      current 软链指向 {libpack.diagnosis.linkTarget || '--'}（{libpack.diagnosis.exists ? '目标存在' : '目标不存在，链已失效'}）
                    </Typography>
                  )}
                  {(libpack.diagnosis?.availableVersions || []).length > 0 && (
                    <Typography variant="caption" sx={{ display: 'block', mt: 0.5 }}>
                      同级可用版本：{libpack.diagnosis.availableVersions.join('、')}
                    </Typography>
                  )}
                </Alert>
              ) : (
                <>
                  <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', my: 2 }}>
                    <Chip
                      size="small"
                      label={libpack.networkMode === 'offline' ? '断网离线模式' : '联网模式'}
                      sx={libpack.networkMode === 'offline'
                        ? { bgcolor: '#fff7e6', color: '#FA8C16' }
                        : { bgcolor: 'var(--os-accent-light)', color: 'var(--os-accent)' }}
                    />
                    <Chip size="small" label={`库包版本 ${libpack.packageVersion || '--'}`} sx={{ bgcolor: '#f6ffed', color: '#52C41A' }} />
                    <Chip size="small" label={`生成时间 ${formatDateTime(libpack.generatedAt)}`} sx={{ bgcolor: '#f5f5f5', color: '#595959' }} />
                  </Box>

                  {(libpack.components || []).length === 0 ? (
                    <Typography variant="body2" sx={{ color: 'text.secondary', py: 1 }}>库包清单为空</Typography>
                  ) : (
                    <TableContainer>
                      <Table size="small" aria-label="libpack-components">
                        <TableHead>
                          <TableRow>
                            <TableCell>库</TableCell>
                            <TableCell>版本</TableCell>
                            <TableCell>数据日期</TableCell>
                            <TableCell>实际文件</TableCell>
                          </TableRow>
                        </TableHead>
                        <TableBody>
                          {libpack.components.map((component) => (
                            <TableRow key={component.name || component.path}>
                              <TableCell>{component.name || component.path}</TableCell>
                              <TableCell>{component.version || '--'}</TableCell>
                              <TableCell>{component.dataDate || '--'}</TableCell>
                              <TableCell>
                                <Chip
                                  size="small"
                                  label={component.present ? '已就位' : '缺失'}
                                  sx={component.present
                                    ? { bgcolor: '#f6ffed', color: '#52C41A', fontSize: 11 }
                                    : { bgcolor: '#fff1f0', color: '#F5222D', fontSize: 11 }}
                                />
                                {component.present && (
                                  <Typography variant="caption" sx={{ ml: 1, color: 'text.secondary' }}>
                                    {formatBytes(component.sizeBytes)}
                                    {component.fileCount != null ? ` / ${component.fileCount} 个文件` : ''}
                                  </Typography>
                                )}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </TableContainer>
                  )}

                  {(libpack.history || []).length > 0 && (
                    <Box sx={{ mt: 2 }}>
                      <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 0.5 }}>最近应用记录</Typography>
                      {(libpack.history || []).map((line, index) => (
                        <Typography key={index} variant="caption" sx={{ display: 'block', fontFamily: 'monospace', color: 'text.secondary' }}>{line}</Typography>
                      ))}
                    </Box>
                  )}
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
                  <TableCell>绑定客户</TableCell>
                  <TableCell>状态</TableCell>
                  <TableCell align="center">操作</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {users.map((u) => (
                  <TableRow key={u.id}>
                    <TableCell>{u.username}</TableCell>
                    <TableCell>{u.displayName}</TableCell>
                    <TableCell>
                      <Box data-testid={`user-row-roles-${u.id}`} sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5 }}>
                        {rolesOfUser(u).map((role) => (
                          <Chip
                            key={role}
                            label={ROLE_LABEL[role] || role}
                            size="small"
                            sx={{ height: 20, fontSize: 11, bgcolor: '#f0f5ff', color: 'var(--os-accent)' }}
                          />
                        ))}
                      </Box>
                      {isSelf(u) && (
                        <Typography variant="caption" sx={{ display: 'block', mt: 0.25, color: 'text.secondary' }}>
                          不能修改自己的角色，请由其他管理员操作
                        </Typography>
                      )}
                    </TableCell>
                    <TableCell>
                      {u.customerId ? (
                        <Chip
                          size="small"
                          label={`客户: ${customerNameOf(u.customerId)}`}
                          sx={{ height: 20, fontSize: 11, bgcolor: '#f6ffed', color: '#389e0d' }}
                        />
                      ) : (
                        <Typography variant="caption" sx={{ color: 'text.secondary' }}>未绑定</Typography>
                      )}
                    </TableCell>
                    <TableCell>
                      <Chip
                        label={u.enabled ? '启用' : '停用'}
                        size="small"
                        sx={{ bgcolor: u.enabled ? '#f6ffed' : '#fff1f0', color: u.enabled ? '#52C41A' : '#F5222D', fontSize: 11 }}
                      />
                    </TableCell>
                    <TableCell align="center">
                      <Button size="small" aria-label={`user-roles-${u.id}`} onClick={() => openRoleEditor(u)} disabled={isSelf(u)} sx={{ textTransform: 'none' }}>
                        编辑角色
                      </Button>
                      {/* 自操作 fail-closed（2026-12-17 审计 P1）：后端 UserAdminService.update
                          拒绝自改 enabled / customerId（400），停用/启用点开只会白吃 400；
                          绑定入口保留（可查看自己当前的绑定），但弹窗内「保存绑定」对自己的行禁用 */}
                      <Button size="small" aria-label={`user-customer-${u.id}`} onClick={() => openBindingEditor(u)} sx={{ textTransform: 'none' }}>
                        {u.customerId ? '改绑客户' : '绑定客户'}
                      </Button>
                      <Tooltip title={isSelf(u) ? '不能停用或启用自己的账号，请由其他管理员操作' : ''}>
                        <span>
                          <Button size="small" aria-label={`user-toggle-${u.id}`} onClick={() => toggleUserEnabled(u)} disabled={isSelf(u)} sx={{ textTransform: 'none' }}>
                            {u.enabled ? '停用' : '启用'}
                          </Button>
                        </span>
                      </Tooltip>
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
              <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary', mb: 0.5 }}>
                角色（可多选）
              </Typography>
              <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                {ROLE_CODES.map((role) => (
                  <FormControlLabel
                    key={role}
                    control={(
                      <Checkbox
                        size="small"
                        checked={newUser.roles.includes(role)}
                        onChange={() => setNewUser({ ...newUser, roles: toggleRole(newUser.roles, role) })}
                        inputProps={{ 'aria-label': `new-role-${role}` }}
                      />
                    )}
                    label={ROLE_LABEL[role]}
                  />
                ))}
              </Box>
            </Grid>
            <Grid item xs={12} sm={6}>
              <FormControl fullWidth size="small">
                <InputLabel id="new-user-customer-label">绑定客户（可选）</InputLabel>
                <Select
                  labelId="new-user-customer-label"
                  value={newUserCustomer}
                  label="绑定客户（可选）"
                  onChange={(e) => setNewUserCustomer(e.target.value)}
                >
                  <MenuItem value="">不绑定</MenuItem>
                  {customers.map((c) => (
                    <MenuItem key={c.id} value={c.id}>{c.name || `客户 #${c.id}`}</MenuItem>
                  ))}
                </Select>
                <Typography variant="caption" sx={{ display: 'block', mt: 0.5, color: customersError ? 'error.main' : 'text.secondary' }}>
                  {customersError || '绑定后该用户只能看到所属客户的数据（客户用户视角）'}
                </Typography>
              </FormControl>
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

      {/* 编辑角色：多选整组提交（后端 roles 权威）；自己的行禁用（P1），空集合提交会被 P3 拒绝 */}
      <Dialog
        open={Boolean(roleEditUser)}
        onClose={() => !roleSubmitting && setRoleEditUser(null)}
        maxWidth="xs"
        fullWidth
      >
        <DialogTitle sx={{ fontWeight: 600 }}>
          编辑角色{roleEditUser ? ` · ${roleEditUser.username}` : ''}
        </DialogTitle>
        <DialogContent>
          {roleFormError && <Alert severity="error" sx={{ mb: 2 }}>{roleFormError}</Alert>}
          {roleEditUser && isSelf(roleEditUser) && (
            <Alert severity="warning" sx={{ mb: 2 }}>
              不能修改自己的角色，请由其他管理员操作
            </Alert>
          )}
          <Box sx={{ display: 'flex', flexDirection: 'column' }}>
            {ROLE_CODES.map((role) => (
              <FormControlLabel
                key={role}
                control={(
                  <Checkbox
                    checked={editRoles.includes(role)}
                    disabled={!roleEditUser || isSelf(roleEditUser)}
                    onChange={() => setEditRoles(toggleRole(editRoles, role))}
                    inputProps={{ 'aria-label': `edit-role-${role}` }}
                  />
                )}
                label={ROLE_LABEL[role]}
              />
            ))}
          </Box>
          <Typography variant="caption" sx={{ display: 'block', mt: 1, color: 'text.secondary' }}>
            提交的是完整角色集合；显式清空会被服务端拒绝（不会静默退回业务用户）。
          </Typography>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setRoleEditUser(null)} disabled={roleSubmitting} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            variant="contained"
            aria-label="user-roles-submit"
            onClick={handleSaveRoles}
            disabled={roleSubmitting || Boolean(roleEditUser && isSelf(roleEditUser))}
            sx={{ textTransform: 'none', borderRadius: 2 }}
          >
            {roleSubmitting ? '保存中…' : '保存'}
          </Button>
        </DialogActions>
      </Dialog>

      {/* 客户绑定：改绑只传 customerId、解绑只传 clearCustomer（二者同传会被后端 400）；
          自己的行禁止解绑（后端拒绝自解绑），未绑定时解绑按钮也禁用 */}
      <Dialog
        open={Boolean(bindingEditUser)}
        onClose={() => !bindingSubmitting && setBindingEditUser(null)}
        maxWidth="xs"
        fullWidth
      >
        <DialogTitle sx={{ fontWeight: 600 }}>
          绑定客户{bindingEditUser ? ` · ${bindingEditUser.username}` : ''}
        </DialogTitle>
        <DialogContent>
          {bindingFormError && <Alert severity="error" sx={{ mb: 2 }}>{bindingFormError}</Alert>}
          <Typography variant="body2" sx={{ mb: 2 }}>
            当前绑定：
            {bindingEditUser?.customerId
              ? customerNameOf(bindingEditUser.customerId)
              : '未绑定'}
          </Typography>
          <FormControl fullWidth size="small" sx={{ mb: 1 }}>
            <InputLabel>绑定客户</InputLabel>
            <Select
              inputProps={{ 'aria-label': 'user-customer-select' }}
              value={bindingCustomerId}
              label="绑定客户"
              onChange={(e) => setBindingCustomerId(e.target.value)}
            >
              <MenuItem value="">不绑定</MenuItem>
              {customers.map((c) => (
                <MenuItem key={c.id} value={c.id}>{c.name || `客户 #${c.id}`}</MenuItem>
              ))}
            </Select>
            <Typography variant="caption" sx={{ display: 'block', mt: 0.5, color: customersError ? 'error.main' : 'text.secondary' }}>
              {customersError || '选择其他客户保存即改绑；解绑立即生效，由服务端校验归属。'}
            </Typography>
          </FormControl>
          {bindingEditUser && isSelf(bindingEditUser) && (
            <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary' }}>
              后端会拒绝自改客户绑定（改绑/解绑都不行）：请由其他管理员操作。
            </Typography>
          )}
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setBindingEditUser(null)} disabled={bindingSubmitting} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            color="warning"
            aria-label="user-customer-unbind"
            onClick={handleUnbindCustomer}
            disabled={bindingSubmitting || !bindingEditUser?.customerId || Boolean(bindingEditUser && isSelf(bindingEditUser))}
            sx={{ textTransform: 'none' }}
          >
            {bindingSubmitting ? '处理中…' : '解绑'}
          </Button>
          <Button
            variant="contained"
            aria-label="user-customer-submit"
            onClick={handleSaveBinding}
            /* 自绑定保存同样 fail-closed：后端拒绝自改 customerId（400），
               点了只会白报错；与解绑按钮的禁用口径对齐 */
            disabled={bindingSubmitting || Boolean(bindingEditUser && isSelf(bindingEditUser))}
            sx={{ textTransform: 'none', borderRadius: 2 }}
          >
            {bindingSubmitting ? '保存中…' : '保存绑定'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}