import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import TextField from '@mui/material/TextField'
import InputAdornment from '@mui/material/InputAdornment'
import Grid from '@mui/material/Grid'
import Avatar from '@mui/material/Avatar'
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'
import SearchIcon from '@mui/icons-material/Search'
import AddIcon from '@mui/icons-material/Add'
import BlockIcon from '@mui/icons-material/Block'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import MenuItem from '@mui/material/MenuItem'
import { RISK_COLORS } from '../utils';
import { fetchSuppliers, upsertSupplier } from '../api/client';
import { useActiveCustomer } from '../hooks/useActiveCustomer';

function normalizeSupplier(supplier) {
  const components = supplier.components || []
  const riskLevel = supplier.risk_level || supplier.level || 'low'
  return {
    id: supplier.supplier_id || supplier.id || supplier.name,
    name: supplier.name || '--',
    packages: supplier.packages ?? (Array.isArray(components) ? components.length : 0),
    risks: supplier.risks ?? supplier.findings_count ?? 0,
    score: supplier.score ?? supplier.security_score ?? 0,
    level: riskLevel,
    status: supplier.blacklist ? 'blacklisted' : String(supplier.status || 'active').toLowerCase(),
    contact: supplier.contact || supplier.email || supplier.phone || '',
  }
}

/** 新建供应商表单初始值：与后端 UpsertSupplierRequest 字段对应。 */
const EMPTY_SUPPLIER_FORM = { name: '', code: '', contact: '', status: 'ACTIVE' }

export default function SupplierCenter() {
  const navigate = useNavigate()
  const [search, setSearch] = useState('')
  const [suppliers, setSuppliers] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [form, setForm] = useState(EMPTY_SUPPLIER_FORM)
  const [submitting, setSubmitting] = useState(false)
  const [formError, setFormError] = useState('')
  const [notice, setNotice] = useState('')

  const customerId = useActiveCustomer()

  const loadSuppliers = useCallback(async () => {
    setLoading(true)
    try {
      const data = await fetchSuppliers({ customerId })
      setSuppliers((data || []).map(normalizeSupplier))
      setError('')
    } catch (err) {
      setError(err.message || '供应商数据加载失败')
    } finally {
      setLoading(false)
    }
  }, [customerId])

  useEffect(() => { loadSuppliers() }, [loadSuppliers, customerId])

  const openCreate = () => {
    setForm(EMPTY_SUPPLIER_FORM)
    setFormError('')
    setCreateOpen(true)
  }

  const handleCreate = async () => {
    const name = form.name.trim()
    // 后端 name 是 @NotBlank，前端先拦一次，省掉一次必然失败的请求
    if (!name) {
      setFormError('请输入供应商名称')
      return
    }
    setSubmitting(true)
    setFormError('')
    try {
      await upsertSupplier({
        name,
        code: form.code.trim(),
        contact: form.contact.trim(),
        status: form.status,
      })
      setCreateOpen(false)
      setNotice(`供应商「${name}」已添加`)
      await loadSuppliers()
    } catch (err) {
      setFormError(err.message || '添加失败，请稍后重试')
    } finally {
      setSubmitting(false)
    }
  }

  const filtered = suppliers.filter(s => !search || s.name.toLowerCase().includes(search.toLowerCase()))

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2.5 }}>
        <Typography variant="h4" sx={{ fontWeight: 600 }}>供应商中心</Typography>
        <Button
          variant="contained"
          startIcon={<AddIcon />}
          aria-label="supplier-create-open"
          onClick={openCreate}
          sx={{ textTransform: 'none', borderRadius: 6 }}
        >
          添加供应商
        </Button>
      </Box>

      {notice && <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>}

      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent sx={{ py: 1.5, '&:last-child': { pb: 1.5 }, px: 2.5 }}>
          <TextField fullWidth size="small" placeholder="搜索供应商名称..." value={search} onChange={(e) => setSearch(e.target.value)}
            InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ fontSize: 18, color: '#8c8c8c' }} /></InputAdornment> }}
            sx={{ '& .MuiOutlinedInput-root': { bgcolor: '#f5f5f5', borderRadius: 2, '& fieldset': { border: 'none' } } }} />
        </CardContent>
      </Card>

      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>供应商名称</TableCell>
                <TableCell align="center">组件数</TableCell>
                <TableCell align="center">风险数</TableCell>
                <TableCell align="center">安全评分</TableCell>
                <TableCell>状态</TableCell>
                <TableCell>联系方式</TableCell>
                <TableCell align="center">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {loading && (
                <TableRow>
                  <TableCell colSpan={7} align="center" sx={{ py: 4 }}>
                    <CircularProgress size={24} />
                  </TableCell>
                </TableRow>
              )}
              {!loading && error && (
                <TableRow>
                  <TableCell colSpan={7}>
                    <Alert severity="error">{error}</Alert>
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={7} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                    暂无供应商数据
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.map((s) => {
                const rc = RISK_COLORS[s.level] || {}
                return (
                  <TableRow key={s.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/suppliers/${s.id}`)}>
                    <TableCell>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                        <Avatar sx={{ width: 28, height: 28, fontSize: 11, bgcolor: s.status === 'blacklisted' ? '#8c8c8c' : 'var(--os-accent)' }}>
                          {s.name.charAt(0)}
                        </Avatar>
                        <Typography variant="body2" sx={{ fontWeight: 500 }}>{s.name}</Typography>
                      </Box>
                    </TableCell>
                    <TableCell align="center">{s.packages}</TableCell>
                    <TableCell align="center"><Typography sx={{ fontWeight: 600, color: s.risks > 10 ? '#F5222D' : 'inherit' }}>{s.risks}</Typography></TableCell>
                    <TableCell align="center">
                      <Chip label={s.score} size="small" sx={{ bgcolor: rc.bg, color: rc.text, fontWeight: 600, fontSize: 12 }} />
                    </TableCell>
                    <TableCell>
                      <Chip label={s.status === 'blacklisted' ? '黑名单' : '正常'} size="small"
                        icon={s.status === 'blacklisted' ? <BlockIcon sx={{ fontSize: 12 }} /> : undefined}
                        sx={{ bgcolor: s.status === 'blacklisted' ? '#fff1f0' : '#f6ffed', color: s.status === 'blacklisted' ? '#F5222D' : '#52C41A', fontSize: 11 }} />
                    </TableCell>
                    <TableCell><Typography variant="caption">{s.contact || '--'}</Typography></TableCell>
                    <TableCell align="center">
                      <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                        onClick={(e) => { e.stopPropagation(); navigate(`/suppliers/${s.id}`) }}>
                        详情
                      </Button>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      {/* 新建供应商：字段与后端 POST /api/suppliers 的 UpsertSupplierRequest 一致 */}
      <Dialog open={createOpen} onClose={() => !submitting && setCreateOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>添加供应商</DialogTitle>
        <DialogContent>
          {formError && <Alert severity="error" sx={{ mb: 2 }}>{formError}</Alert>}
          <TextField
            autoFocus fullWidth required label="供应商名称" size="small" sx={{ mt: 1, mb: 2 }}
            value={form.name}
            onChange={(e) => setForm({ ...form, name: e.target.value })}
          />
          <TextField
            fullWidth label="供应商编号" size="small" sx={{ mb: 2 }}
            helperText="留空时按名称自动生成"
            value={form.code}
            onChange={(e) => setForm({ ...form, code: e.target.value })}
          />
          <TextField
            fullWidth label="联系方式" size="small" sx={{ mb: 2 }}
            value={form.contact}
            onChange={(e) => setForm({ ...form, contact: e.target.value })}
          />
          <TextField
            fullWidth select label="状态" size="small"
            value={form.status}
            onChange={(e) => setForm({ ...form, status: e.target.value })}
          >
            <MenuItem value="ACTIVE">正常</MenuItem>
            <MenuItem value="BLACKLISTED">黑名单</MenuItem>
          </TextField>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setCreateOpen(false)} disabled={submitting} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            variant="contained"
            aria-label="supplier-create-submit"
            onClick={handleCreate}
            disabled={submitting}
            sx={{ textTransform: 'none', borderRadius: 2 }}
          >
            {submitting ? '添加中…' : '添加'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}