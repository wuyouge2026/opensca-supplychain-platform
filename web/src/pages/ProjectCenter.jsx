import React, { useCallback, useEffect, useState } from 'react'
import { usePermissions } from '../hooks/usePermissions'
import { useNavigate, useSearchParams } from 'react-router-dom'
import Box from '@mui/material/Box'
import MenuItem from '@mui/material/MenuItem'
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
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import SearchIcon from '@mui/icons-material/Search'
import AddIcon from '@mui/icons-material/Add'
import { RISK_COLORS, getLevelFromScore, formatDateTime } from '../utils'
import { fetchProjects, upsertProject, fetchCustomers } from '../api/client'
import { changeProjectStatus, PROJECT_STATUS_LABELS } from '../api/projects'
import { useActiveCustomer } from '../hooks/useActiveCustomer'

function normalizeProject(project) {
  const score = Math.round(project.latest_score ?? project.score ?? 0)
  return {
    id: project.project_id || project.id || project.project_name,
    name: project.project_name || project.name || '--',
    version: project.version || '--',
    scans: project.total_scans ?? project.scans ?? 0,
    components: project.total_assets ?? project.components ?? 0,
    risks: project.total_findings ?? project.risks ?? 0,
    score,
    level: project.latest_level || project.level || getLevelFromScore(score),
    lastScan: project.last_scan_at || project.updated_at || project.created_at || '',
    // 项目状态六态（P1）：存量行仍是 ACTIVE，DRAFT 只出现在新创建的项目上
    status: String(project.status || 'ACTIVE').toUpperCase(),
  }
}

/** 新建项目表单的初始值：与后端 CreateProjectRequest 字段一一对应。 */
const EMPTY_FORM = { name: '', code: '', supplierName: '', owner: '', description: '', customerId: '' }

export default function ProjectCenter() {
  const navigate = useNavigate()
  const [search, setSearch] = useState('')
  const [projects, setProjects] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  // URL ?customerId= 预填（客户详情「新建项目」入口跳转过来时自动选中客户）
  const [searchParams] = useSearchParams()
  const presetCustomerId = searchParams.get('customerId') || ''
  const [form, setForm] = useState({ ...EMPTY_FORM, customerId: presetCustomerId })
  const [submitting, setSubmitting] = useState(false)
  const [formError, setFormError] = useState('')
  const [notice, setNotice] = useState('')
  const { has, loading: permissionsLoading } = usePermissions()
  // project:edit：新建项目入口（fail-closed：未加载/无权限都不渲染）
  const canEditProject = !permissionsLoading && has('project:edit')

  const customerId = useActiveCustomer()
  const [customers, setCustomers] = useState([])

  const loadProjects = useCallback(async () => {
    setLoading(true)
    try {
      const data = await fetchProjects({ customerId })
      setProjects((data || []).map(normalizeProject))
      setError('')
    } catch (err) {
      setError(err.message || '项目数据加载失败')
    } finally {
      setLoading(false)
    }
  }, [customerId])

  // 新建项目表单的客户下拉
  useEffect(() => {
    fetchCustomers().then((list) => setCustomers(list || [])).catch(() => setCustomers([]))
  }, [])

  useEffect(() => {
    let mounted = true
    fetchProjects({ customerId })
      .then(data => {
        if (mounted) setProjects((data || []).map(normalizeProject))
      })
      .catch(err => {
        if (mounted) setError(err.message || '项目数据加载失败')
      })
      .finally(() => {
        if (mounted) setLoading(false)
      })
    return () => { mounted = false }
  }, [customerId])

  const openCreate = () => {
    setForm(EMPTY_FORM)
    setFormError('')
    setCreateOpen(true)
  }

  const closeCreate = () => {
    if (submitting) return
    setCreateOpen(false)
  }

  const handleCreate = useCallback(async () => {
    const name = form.name.trim()
    // 后端 name 是 @NotBlank，前端先拦一次，省掉一次必然失败的请求
    if (!name) {
      setFormError('请输入项目名称')
      return
    }
    setSubmitting(true)
    setFormError('')
    try {
      const created = await upsertProject({
        name,
        code: form.code.trim(),
        supplierName: form.supplierName.trim(),
        owner: form.owner.trim(),
        description: form.description.trim(),
        // 客户归属：表单选择优先；表单未选时回落到当前激活客户上下文
        customerId: form.customerId || customerId || null,
      })
      // P1 六态：创建端点写 status='DRAFT'，创建后立即激活（失败不阻断——项目已存在，
      // 用户可在详情页用「状态推进」手动激活）
      const createdId = created?.id
      if (createdId) {
        try {
          await changeProjectStatus(createdId, { status: 'ACTIVE', reason: '创建后自动激活' })
        } catch (activateErr) {
          console.warn('[ProjectCenter] 创建后自动激活失败（可在详情页手动推进）:', activateErr)
        }
      }
      setCreateOpen(false)
      setForm(EMPTY_FORM)
      setNotice(`项目「${name}」已创建`)
      await loadProjects()
    } catch (err) {
      setFormError(err.message || '创建失败，请稍后重试')
    } finally {
      setSubmitting(false)
    }
  }, [form, loadProjects, customerId])

  const filtered = projects.filter(p => !search || p.name.toLowerCase().includes(search.toLowerCase()))

  const stats = [
    { label: '项目总数', value: projects.length, color: 'var(--os-accent)' },
    { label: '总扫描数', value: projects.reduce((s, p) => s + p.scans, 0), color: '#52C41A' },
    { label: '高危项目', value: projects.filter(p => p.level === 'high' || p.level === 'critical').length, color: '#F5222D' },
    { label: '总组件数', value: projects.reduce((s, p) => s + p.components, 0), color: '#13C2C2' },
  ]

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2.5 }}>
        <Typography variant="h4" sx={{ fontWeight: 600 }}>项目中心</Typography>
        {canEditProject && (
        <Button
          variant="contained"
          startIcon={<AddIcon />}
          aria-label="project-create-open"
          onClick={openCreate}
          sx={{ textTransform: 'none', borderRadius: 6 }}
        >
          新建项目
        </Button>
        )}
      </Box>

      {notice && <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>}

      {/* Stats */}
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        {stats.map((s, i) => (
          <Grid item xs={6} sm={3} key={i}>
            <Card sx={{ borderRadius: 2, '&:hover': { boxShadow: '0 2px 8px rgba(0,0,0,0.08)' } }}>
              <CardContent sx={{ py: 2, px: 2.5, '&:last-child': { pb: 2 } }}>
                <Typography variant="caption" sx={{ color: 'text.secondary', fontWeight: 500 }}>{s.label}</Typography>
                <Typography variant="h4" sx={{ fontWeight: 700, color: s.color, mt: 0.5 }}>{s.value}</Typography>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>

      {/* Search */}
      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent sx={{ py: 1.5, '&:last-child': { pb: 1.5 }, px: 2.5 }}>
          <TextField
            fullWidth size="small" placeholder="搜索项目名称..."
            value={search} onChange={(e) => setSearch(e.target.value)}
            InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ fontSize: 18, color: '#8c8c8c' }} /></InputAdornment> }}
            sx={{ '& .MuiOutlinedInput-root': { bgcolor: '#f5f5f5', borderRadius: 2, '& fieldset': { border: 'none' } } }}
          />
        </CardContent>
      </Card>

      {/* Table */}
      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>项目名称</TableCell>
                <TableCell>状态</TableCell>
                <TableCell>版本</TableCell>
                <TableCell align="center">扫描次数</TableCell>
                <TableCell align="center">组件数</TableCell>
                <TableCell align="center">风险数</TableCell>
                <TableCell align="center">综合评分</TableCell>
                <TableCell>最近扫描</TableCell>
                <TableCell align="center">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {loading && (
                <TableRow>
                  <TableCell colSpan={9} align="center" sx={{ py: 4 }}>
                    <CircularProgress size={24} />
                  </TableCell>
                </TableRow>
              )}
              {!loading && error && (
                <TableRow>
                  <TableCell colSpan={9}>
                    <Alert severity="error">{error}</Alert>
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={9} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                    暂无项目数据
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.map((p) => {
                const rc = RISK_COLORS[p.level] || {}
                return (
                  <TableRow key={p.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/projects/${p.id}`)}>
                    <TableCell><Typography variant="body2" sx={{ fontWeight: 500 }}>{p.name}</Typography></TableCell>
                    <TableCell>
                      {/* 项目状态六态 chip（P1）：草稿/进行中/待整改/待验证/已闭环/已归档 */}
                      <Chip size="small" variant="outlined" sx={{ fontSize: 11 }}
                        label={PROJECT_STATUS_LABELS[p.status] || p.status}
                        data-testid={`project-status-cell-${p.id}`} />
                    </TableCell>
                    <TableCell><Typography variant="caption">{p.version}</Typography></TableCell>
                    <TableCell align="center"><Chip label={p.scans} size="small" variant="outlined" sx={{ fontSize: 11 }} /></TableCell>
                    <TableCell align="center">{p.components}</TableCell>
                    <TableCell align="center"><Typography sx={{ fontWeight: 600, color: p.risks > 20 ? '#F5222D' : 'inherit' }}>{p.risks}</Typography></TableCell>
                    <TableCell align="center">
                      <Chip label={p.score} size="small" sx={{ bgcolor: rc.bg, color: rc.text, fontWeight: 600, fontSize: 12 }} />
                    </TableCell>
                    <TableCell><Typography variant="caption">{formatDateTime(p.lastScan)}</Typography></TableCell>
                    <TableCell align="center">
                      <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                        onClick={(e) => { e.stopPropagation(); navigate(`/projects/${p.id}`) }}>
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

      {/* 新建项目：字段与后端 POST /api/projects 的 CreateProjectRequest 一致 */}
      <Dialog open={createOpen} onClose={closeCreate} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>新建项目</DialogTitle>
        <DialogContent>
          {formError && <Alert severity="error" sx={{ mb: 2 }}>{formError}</Alert>}
          <TextField
            autoFocus fullWidth required label="项目名称" size="small" sx={{ mt: 1, mb: 2 }}
            value={form.name}
            onChange={(e) => setForm({ ...form, name: e.target.value })}
          />
          <TextField
            fullWidth label="项目编号" size="small" sx={{ mb: 2 }}
            helperText="留空时按项目名称自动生成"
            value={form.code}
            onChange={(e) => setForm({ ...form, code: e.target.value })}
          />
          <TextField
            select fullWidth label="所属客户" size="small" sx={{ mb: 2 }}
            helperText="决定该项目在哪个客户的视角下可见"
            value={form.customerId || (customerId ? String(customerId) : '')}
            onChange={(e) => setForm({ ...form, customerId: e.target.value })}
          >
            {/* P0 修复：客户必填——无主项目会让客户聚合链断头（2026-12-09） */}
            {customers.map((c) => (
              <MenuItem key={c.id} value={String(c.id)}>{c.name}</MenuItem>
            ))}
          </TextField>
          <TextField
            fullWidth label="供应商" size="small" sx={{ mb: 2 }}
            value={form.supplierName}
            onChange={(e) => setForm({ ...form, supplierName: e.target.value })}
          />
          <TextField
            fullWidth label="负责人" size="small" sx={{ mb: 2 }}
            value={form.owner}
            onChange={(e) => setForm({ ...form, owner: e.target.value })}
          />
          <TextField
            fullWidth label="项目说明" size="small" multiline minRows={2} maxRows={4}
            value={form.description}
            onChange={(e) => setForm({ ...form, description: e.target.value })}
          />
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={closeCreate} disabled={submitting} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            variant="contained"
            aria-label="project-create-submit"
            onClick={handleCreate}
            disabled={submitting}
            sx={{ textTransform: 'none', borderRadius: 2 }}
          >
            {submitting ? '创建中…' : '创建'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}