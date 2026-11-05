import React, { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Typography from '@mui/material/Typography'
import Button from '@mui/material/Button'
import TextField from '@mui/material/TextField'
import MenuItem from '@mui/material/MenuItem'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import Alert from '@mui/material/Alert'
import Grid from '@mui/material/Grid'
import CircularProgress from '@mui/material/CircularProgress'
import BusinessIcon from '@mui/icons-material/Business'
import AddIcon from '@mui/icons-material/Add'
import SearchIcon from '@mui/icons-material/Search'
import PublicIcon from '@mui/icons-material/Public'
import LoginIcon from '@mui/icons-material/Login'
import { fetchCustomers, createCustomer, setActiveCustomerId } from '../api/client'

/**
 * 客户选择门页（2026-11-04 多客户隔离强制门）：
 *
 * 登录认证通过后、进入业务工作台前，业务用户（USER）必须先确定本次会话服务的客户；
 * 管理员（ADMIN）额外提供"全部客户视角"入口（审计/数据治理需要全租户视野）。
 *
 * 不把客户选择混进登录页：认证边界（token↔租户）与业务维度（客户）保持分离，
 * 客户列表只在已认证会话内可见。
 */
export default function SelectCustomer() {
  const navigate = useNavigate()
  const [customers, setCustomers] = useState(null)
  const [search, setSearch] = useState('')
  const [error, setError] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  // 2026-11-04 客户档案扩展（网络安全检查字段）：建档时一并填写，报告概况章直接引用
  const [form, setForm] = useState({
    name: '', contact: '', industry: '', description: '',
    creditCode: '', orgType: '', contactPhone: '', contactEmail: '', address: '', securityLevel: '',
  })
  const [submitting, setSubmitting] = useState(false)
  const [formError, setFormError] = useState('')

  // 与 Layout 的角色判定一致：未知/空角色按最小权限处理（看不到全租户入口）
  const isAdmin = useMemo(() => {
    try {
      return String(JSON.parse(localStorage.getItem('user') || '{}').role || '').toLowerCase() === 'admin'
    } catch {
      return false
    }
  }, [])

  useEffect(() => {
    fetchCustomers()
      .then((list) => setCustomers(list || []))
      .catch((e) => {
        setCustomers([])
        setError(e.message || '客户列表加载失败')
      })
  }, [])

  const enter = (customerId) => {
    setActiveCustomerId(String(customerId))
    navigate('/', { replace: true })
  }

  const enterAll = () => {
    setActiveCustomerId('')
    navigate('/', { replace: true })
  }

  const handleCreate = async () => {
    const name = form.name.trim()
    if (!name) {
      setFormError('请输入客户名称')
      return
    }
    setSubmitting(true)
    setFormError('')
    try {
      const created = await createCustomer({
        name,
        contact: form.contact.trim(),
        industry: form.industry.trim(),
        description: form.description.trim(),
        creditCode: form.creditCode.trim(),
        orgType: form.orgType,
        contactPhone: form.contactPhone.trim(),
        contactEmail: form.contactEmail.trim(),
        address: form.address.trim(),
        securityLevel: form.securityLevel,
      })
      setCreateOpen(false)
      setForm({ name: '', contact: '', industry: '', description: '',
        creditCode: '', orgType: '', contactPhone: '', contactEmail: '', address: '', securityLevel: '' })
      // 新建即选中进入，减少一步操作
      const newId = created?.id ?? created?.data?.id
      if (newId) enter(newId)
      else return fetchCustomers().then((l) => setCustomers(l || []))
    } catch (err) {
      setFormError(err.message || '创建失败，请稍后重试')
    } finally {
      setSubmitting(false)
    }
  }

  const filtered = (customers || []).filter((c) =>
    !search.trim() ||
    (c.name || '').toLowerCase().includes(search.trim().toLowerCase()) ||
    (c.code || '').toLowerCase().includes(search.trim().toLowerCase()))

  return (
    <Box sx={{
      minHeight: '100vh', display: 'flex', alignItems: 'flex-start', justifyContent: 'center',
      bgcolor: '#f5f6f8', pt: { xs: 4, md: 8 }, px: 2, pb: 4,
    }}>
      <Box sx={{ width: '100%', maxWidth: 860 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 0.5 }}>
          <BusinessIcon sx={{ color: '#07c160' }} />
          <Typography variant="h5" sx={{ fontWeight: 700 }}>选择客户</Typography>
        </Box>
        <Typography variant="body2" sx={{ color: 'text.secondary', mb: 3 }}>
          进入工作台前请先确定本次服务的客户；后续页面数据将按该客户隔离展示，顶栏可随时切换。
        </Typography>

        <Box sx={{ display: 'flex', gap: 1.5, mb: 2.5, alignItems: 'center', flexWrap: 'wrap' }}>
          <TextField
            size="small" placeholder="搜索客户名称 / 编号"
            value={search} onChange={(e) => setSearch(e.target.value)}
            data-testid="select-customer-search"
            InputProps={{ startAdornment: <SearchIcon sx={{ fontSize: 18, color: '#8c8c8c', mr: 0.5 }} /> }}
            sx={{ width: 280, '& .MuiOutlinedInput-root': { bgcolor: '#fff', borderRadius: 2, fontSize: 13 } }}
          />
          <Box sx={{ flexGrow: 1 }} />
          <Button
            variant="outlined" startIcon={<AddIcon />} onClick={() => setCreateOpen(true)}
            data-testid="select-customer-create" sx={{ textTransform: 'none', bgcolor: '#fff' }}
          >
            新建客户
          </Button>
          {isAdmin && (
            <Button
              variant="contained" startIcon={<PublicIcon />} onClick={enterAll}
              data-testid="select-customer-all" sx={{ textTransform: 'none' }}
            >
              全部客户视角
            </Button>
          )}
        </Box>

        {error && <Alert severity="warning" sx={{ mb: 2 }}>{error}</Alert>}

        {customers === null ? (
          <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}><CircularProgress /></Box>
        ) : filtered.length === 0 ? (
          <Card sx={{ borderRadius: 2 }}>
            <CardContent sx={{ textAlign: 'center', py: 6 }}>
              <Typography color="text.secondary">
                {search ? '没有匹配的客户' : '还没有客户档案——点击右上角「新建客户」开始'}
              </Typography>
            </CardContent>
          </Card>
        ) : (
          <Grid container spacing={2}>
            {filtered.map((c) => (
              <Grid item xs={12} sm={6} md={4} key={c.id}>
                <Card
                  data-testid={`select-customer-card-${c.id}`}
                  onClick={() => enter(c.id)}
                  sx={{
                    cursor: 'pointer', borderRadius: 2, transition: 'all .15s ease',
                    '&:hover': { boxShadow: 6, transform: 'translateY(-2px)', borderColor: '#07c160' },
                  }}
                >
                  <CardContent>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1 }}>
                      <BusinessIcon sx={{ fontSize: 20, color: '#07c160' }} />
                      <Typography sx={{ fontWeight: 600, fontSize: 15, noWrap: true }}>{c.name}</Typography>
                    </Box>
                    <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary' }}>
                      编号 {c.code || '-'}{c.industry ? ` · ${c.industry}` : ''}
                    </Typography>
                    <Button
                      size="small" startIcon={<LoginIcon />} tabIndex={-1}
                      sx={{ mt: 1.5, textTransform: 'none', pointerEvents: 'none' }}
                    >
                      进入客户视角
                    </Button>
                  </CardContent>
                </Card>
              </Grid>
            ))}
          </Grid>
        )}
      </Box>

      {/* 新建客户 */}
      <Dialog open={createOpen} onClose={() => { if (!submitting) setCreateOpen(false) }} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>新建客户（网络安全检查单位信息）</DialogTitle>
        <DialogContent>
          {formError && <Alert severity="error" sx={{ mb: 2, mt: 1 }}>{formError}</Alert>}
          <TextField
            autoFocus fullWidth required label="客户名称" size="small" sx={{ mt: 1, mb: 2 }}
            value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })}
          />
          <TextField
            fullWidth label="联系人" size="small" sx={{ mb: 2 }}
            value={form.contact} onChange={(e) => setForm({ ...form, contact: e.target.value })}
          />
          <TextField
            fullWidth select label="行业" size="small" sx={{ mb: 2 }}
            value={form.industry} onChange={(e) => setForm({ ...form, industry: e.target.value })}
          >
            <MenuItem value="">（未设置）</MenuItem>
            {['信息技术', '医疗', '金融', '能源', '政务', '制造', '互联网', '其他'].map((i) => (
              <MenuItem key={i} value={i}>{i}</MenuItem>
            ))}
          </TextField>
          <TextField
            fullWidth multiline minRows={2} maxRows={4} label="客户简介" size="small" sx={{ mb: 2 }}
            helperText="将用于客户整体报告的“客户概况”章，建议写明单位性质与评估背景"
            value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })}
          />
          <Typography variant="caption" sx={{ display: 'block', mb: 1, color: 'text.secondary', fontWeight: 600 }}>
            网络安全检查单位信息
          </Typography>
          <Grid container spacing={2}>
            <Grid item xs={12} sm={6}>
              <TextField fullWidth size="small" label="统一社会信用代码" value={form.creditCode}
                onChange={(e) => setForm({ ...form, creditCode: e.target.value })} />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField fullWidth select size="small" label="单位性质" value={form.orgType}
                onChange={(e) => setForm({ ...form, orgType: e.target.value })}>
                <MenuItem value="">（未设置）</MenuItem>
                {['国有企事业单位', '民营', '中外合资', '外商独资', '上市公司', '其他'].map((i) => (
                  <MenuItem key={i} value={i}>{i}</MenuItem>
                ))}
              </TextField>
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField fullWidth size="small" label="联系人手机号" value={form.contactPhone}
                onChange={(e) => setForm({ ...form, contactPhone: e.target.value })} />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField fullWidth size="small" label="联系人邮箱" value={form.contactEmail}
                onChange={(e) => setForm({ ...form, contactEmail: e.target.value })} />
            </Grid>
            <Grid item xs={12}>
              <TextField fullWidth size="small" label="单位地址" value={form.address}
                onChange={(e) => setForm({ ...form, address: e.target.value })} />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField fullWidth select size="small" label="数据安全级别" value={form.securityLevel}
                onChange={(e) => setForm({ ...form, securityLevel: e.target.value })}>
                <MenuItem value="">（未设置）</MenuItem>
                {['公开', '内部', '敏感', '涉密'].map((i) => (
                  <MenuItem key={i} value={i}>{i}</MenuItem>
                ))}
              </TextField>
            </Grid>
          </Grid>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setCreateOpen(false)} disabled={submitting} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            variant="contained" onClick={handleCreate} disabled={submitting}
            data-testid="select-customer-create-submit" sx={{ textTransform: 'none' }}
          >
            {submitting ? '创建中…' : '创建并进入'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}
