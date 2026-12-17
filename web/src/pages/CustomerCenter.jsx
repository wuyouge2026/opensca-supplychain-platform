import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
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
import MenuItem from '@mui/material/MenuItem'
import Grid from '@mui/material/Grid'
import Alert from '@mui/material/Alert'
import AddIcon from '@mui/icons-material/Add'
import { fetchCustomers, createCustomer, deleteCustomer, setActiveCustomerId } from '../api/client';
import { isAdminFromStoredIdentity } from '../access/identity';
import { formatDateTime } from '../utils';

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
  const [deleteError, setDeleteError] = useState('')
  const [notice, setNotice] = useState('')
  // 删除客户（R4）：仅 ADMIN 可见——删除不可逆，且需清理激活上下文。
  // C5 / R24：判定读角色集合（access/identity），单值 role 仅在集合缺失时兜底。
  const isAdmin = isAdminFromStoredIdentity()
  const [deleteTarget, setDeleteTarget] = useState(null)
  const [deleting, setDeleting] = useState(false)
  const EMPTY_CUSTOMER_FORM = {
  name: '', code: '', contact: '', industry: '', description: '',
  creditCode: '', orgType: '', contactPhone: '', contactEmail: '', address: '', securityLevel: '',
}
const [form, setForm] = useState(EMPTY_CUSTOMER_FORM)

  const load = () => {
    setLoading(true)
    fetchCustomers().then(data => setCustomers(data || []))
      .catch(err => setError(err.message || '加载客户失败'))
      .finally(() => setLoading(false))
  }

  useEffect(() => { load() }, [])

  // 删除执行（两模式）：cascade=false 严格模式（后端有挂接数据时拒绝）；
  // cascade=true 级联删除（对话框二次确认后进入）。成功后清理激活视角并刷新列表。
  const runDelete = async (cascade) => {
    setDeleting(true)
    setDeleteError('')
    try {
      await deleteCustomer(deleteTarget.id, { cascade })
      if (String(localStorage.getItem('activeCustomerId') || '') === String(deleteTarget.id)) {
        setActiveCustomerId('')
      }
      setDeleteTarget(null)
      setNotice(cascade
        ? `客户「${deleteTarget.name}」及其挂接数据已级联删除`
        : `客户「${deleteTarget.name}」已删除`)
      load()
    } catch (err) {
      setDeleteError(err.message || '删除失败')
    } finally {
      setDeleting(false)
    }
  }

  const handleCreate = async () => {
    if (!form.name.trim()) { setFormError('客户名称不能为空'); return }
    setSubmitting(true)
    setFormError('')
    try {
      const created = await createCustomer(form)
      setDialogOpen(false)
      setForm(EMPTY_CUSTOMER_FORM)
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

      {notice && <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>}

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
                    {isAdmin && (
                      <Button
                        size="small" variant="text" color="error" sx={{ textTransform: 'none', fontSize: 12 }}
                        data-testid={`customer-delete-${c.id}`}
                        onClick={(e) => { e.stopPropagation(); setDeleteTarget(c) }}>
                        删除
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      {/* 删除确认（防误删）。两模式：零引用客户走严格删除；有挂接数据时提供
          「仅删除空客户（严格）」与「级联删除（客户+全部挂接数据，不可恢复）」双按钮。 */}
      <Dialog open={Boolean(deleteTarget)} onClose={() => !deleting && setDeleteTarget(null)} maxWidth="xs" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>删除客户</DialogTitle>
        <DialogContent>
          {deleteError && <Alert severity="error" sx={{ mb: 2 }}>{deleteError}</Alert>}
          <Typography variant="body2">
            确认删除客户 <b>{deleteTarget?.name}</b>（{deleteTarget?.code}）？
          </Typography>
          {(deleteTarget?.softwareCount ?? 0) > 0 || (deleteTarget?.assessmentCount ?? 0) > 0 ? (
            <>
              <Typography variant="caption" sx={{ display: 'block', mt: 1, color: 'text.secondary' }}>
                该客户名下有 {deleteTarget?.softwareCount ?? 0} 个软件、{deleteTarget?.assessmentCount ?? 0} 份管理评估。
                严格模式仅能删除零引用客户；级联模式会一并删除其全部软件/扫描/评估/发现/资产数据——
                报告与审计日志保留，门户用户仅解绑不删除，<b>删除后不可恢复</b>。
              </Typography>
              <Typography variant="caption" sx={{ display: 'block', mt: 0.5, color: 'text.secondary' }}>
                若该客户正处激活视角，删除后自动退出该视角。
              </Typography>
            </>
          ) : (
            <Typography variant="caption" sx={{ display: 'block', mt: 1, color: 'text.secondary' }}>
              该客户暂无挂接的软件与管理评估，可直接删除；若该客户正处激活视角，删除后自动退出该视角。
            </Typography>
          )}
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setDeleteTarget(null)} disabled={deleting} sx={{ textTransform: 'none' }}>取消</Button>
          {(deleteTarget?.softwareCount ?? 0) > 0 || (deleteTarget?.assessmentCount ?? 0) > 0 ? (
            <>
              <Button
                variant="text" disabled={deleting}
                data-testid="customer-delete-strict"
                onClick={() => runDelete(false)}
                sx={{ textTransform: 'none' }}
              >
                仅删除空客户（先自行处理挂接）
              </Button>
              <Button
                variant="contained" color="error" disabled={deleting}
                data-testid="customer-delete-cascade"
                onClick={() => runDelete(true)}
                sx={{ textTransform: 'none' }}
              >
                级联删除（客户+全部软件/项目/扫描/评估数据，报告与审计保留，不可恢复）
              </Button>
            </>
          ) : (
            <Button
              variant="contained" color="error" disabled={deleting}
              data-testid="customer-delete-confirm"
              onClick={() => runDelete(false)}
              sx={{ textTransform: 'none' }}
            >
              {deleting ? '删除中…' : '确认删除'}
            </Button>
          )}
        </DialogActions>
      </Dialog>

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
          <Typography variant="caption" sx={{ display: 'block', mt: 1, mb: 0.5, color: 'text.secondary', fontWeight: 600 }}>
            网络安全检查单位信息
          </Typography>
          <Grid container spacing={2}>
            <Grid item xs={12} sm={6}>
              <TextField fullWidth size="small" label="统一社会信用代码" value={form.creditCode}
                onChange={e => setForm(prev => ({ ...prev, creditCode: e.target.value }))} />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField fullWidth select size="small" label="单位性质" value={form.orgType}
                onChange={e => setForm(prev => ({ ...prev, orgType: e.target.value }))}>
                <MenuItem value="">（未设置）</MenuItem>
                {['国有企事业单位', '民营', '中外合资', '外商独资', '上市公司', '其他'].map((i) => (
                  <MenuItem key={i} value={i}>{i}</MenuItem>
                ))}
              </TextField>
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField fullWidth size="small" label="联系人手机号" value={form.contactPhone}
                onChange={e => setForm(prev => ({ ...prev, contactPhone: e.target.value }))} />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField fullWidth size="small" label="联系人邮箱" value={form.contactEmail}
                onChange={e => setForm(prev => ({ ...prev, contactEmail: e.target.value }))} />
            </Grid>
            <Grid item xs={12}>
              <TextField fullWidth size="small" label="单位地址" value={form.address}
                onChange={e => setForm(prev => ({ ...prev, address: e.target.value }))} />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField fullWidth select size="small" label="数据安全级别" value={form.securityLevel}
                onChange={e => setForm(prev => ({ ...prev, securityLevel: e.target.value }))}>
                <MenuItem value="">（未设置）</MenuItem>
                {['公开', '内部', '敏感', '涉密'].map((i) => (
                  <MenuItem key={i} value={i}>{i}</MenuItem>
                ))}
              </TextField>
            </Grid>
          </Grid>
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
