import React, { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Typography from '@mui/material/Typography'
import Box from '@mui/material/Box'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import TextField from '@mui/material/TextField'
import Alert from '@mui/material/Alert'
import AddIcon from '@mui/icons-material/Add'
import { fetchCustomers, createCustomer } from '../api/client'
import { formatDateTime } from '../utils'

/**
 * 客户中心（客户维度重构 P1）：客户 = 被评估单位。
 * 一个客户多个软件做技术评估；管理评估按客户只做一次；整体报告按客户出。
 */
export default function CustomerCenter() {
  const navigate = useNavigate()
  const [customers, setCustomers] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [dialogOpen, setDialogOpen] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [formError, setFormError] = useState('')
  const [form, setForm] = useState({ name: '', code: '', contact: '', industry: '', description: '' })

  const load = () => {
    setLoading(true)
    fetchCustomers().then(data => setCustomers(data || []))
      .catch(err => setError(err.message || '加载客户失败'))
      .finally(() => setLoading(false))
  }

  useEffect(() => { load() }, [])

  const handleCreate = async () => {
    if (!form.name.trim()) { setFormError('客户名称不能为空'); return }
    setSubmitting(true)
    setFormError('')
    try {
      const created = await createCustomer(form)
      setDialogOpen(false)
      setForm({ name: '', code: '', contact: '', industry: '', description: '' })
      navigate(`/customers/${created.id}`)
    } catch (err) {
      setFormError(err.message || '创建失败')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box>
          <Typography variant="h5" sx={{ fontWeight: 600 }}>客户中心</Typography>
          <Typography variant="caption" sx={{ color: 'text.secondary' }}>
            客户是被评估单位：其多个软件分别做技术评估，管理评估按客户只做一次，整体报告按客户出
          </Typography>
        </Box>
        <Button variant="contained" startIcon={<AddIcon />} onClick={() => setDialogOpen(true)} sx={{ textTransform: 'none' }}>
          新建客户
        </Button>
      </Box>

      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ fontWeight: 600 }}>客户名称</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>编号</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>行业</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>软件数</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>管理评估</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>创建时间</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {loading && (
                <TableRow><TableCell colSpan={7} align="center" sx={{ py: 5 }}><CircularProgressInline /></TableCell></TableRow>
              )}
              {!loading && customers.length === 0 && (
                <TableRow><TableCell colSpan={7} align="center" sx={{ py: 5, color: error ? 'error.main' : 'text.secondary' }}>{error || '暂无客户'}</TableCell></TableRow>
              )}
              {!loading && customers.map(c => (
                <TableRow key={c.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/customers/${c.id}`)}>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>{c.name}</Typography>
                    {c.description && <Typography variant="caption" sx={{ color: 'text.secondary' }}>{c.description}</Typography>}
                  </TableCell>
                  <TableCell><Typography variant="body2" sx={{ fontSize: 13 }}>{c.code}</Typography></TableCell>
                  <TableCell><Typography variant="body2" sx={{ fontSize: 13 }}>{c.industry || '--'}</Typography></TableCell>
                  <TableCell><Chip label={c.softwareCount ?? 0} size="small" variant="outlined" sx={{ fontSize: 11 }} /></TableCell>
                  <TableCell><Chip label={c.assessmentCount ?? 0} size="small" variant="outlined" sx={{ fontSize: 11 }} /></TableCell>
                  <TableCell><Typography variant="body2" sx={{ fontSize: 13 }}>{formatDateTime(c.createdAt)}</Typography></TableCell>
                  <TableCell>
                    <Button size="small" variant="text" sx={{ textTransform: 'none', fontSize: 12 }}
                      onClick={(e) => { e.stopPropagation(); navigate(`/customers/${c.id}`) }}>
                      进入
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      <Dialog open={dialogOpen} onClose={() => !submitting && setDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>新建客户</DialogTitle>
        <DialogContent>
          {formError && <Alert severity="error" sx={{ mb: 2 }}>{formError}</Alert>}
          <TextField autoFocus fullWidth label="客户名称 *" margin="dense" value={form.name}
            onChange={e => setForm(prev => ({ ...prev, name: e.target.value }))} />
          <TextField fullWidth label="编号（留空自动生成）" margin="dense" value={form.code}
            onChange={e => setForm(prev => ({ ...prev, code: e.target.value }))} />
          <TextField fullWidth label="联系人" margin="dense" value={form.contact}
            onChange={e => setForm(prev => ({ ...prev, contact: e.target.value }))} />
          <TextField fullWidth label="行业" margin="dense" value={form.industry}
            onChange={e => setForm(prev => ({ ...prev, industry: e.target.value }))} />
          <TextField fullWidth multiline rows={2} label="描述" margin="dense" value={form.description}
            onChange={e => setForm(prev => ({ ...prev, description: e.target.value }))} />
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setDialogOpen(false)} disabled={submitting} sx={{ textTransform: 'none' }}>取消</Button>
          <Button variant="contained" onClick={handleCreate} disabled={submitting} sx={{ textTransform: 'none' }}>
            {submitting ? '创建中…' : '创建'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}

function CircularProgressInline() {
  return <Typography variant="body2" sx={{ color: 'text.secondary' }}>加载中…</Typography>
}
