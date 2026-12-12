import React, { useState, useEffect } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import Grid from '@mui/material/Grid'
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
import Select from '@mui/material/Select'
import FormControl from '@mui/material/FormControl'
import InputLabel from '@mui/material/InputLabel'
import Alert from '@mui/material/Alert'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import AddIcon from '@mui/icons-material/Add'
import { fetchCustomer, createChecklistAssessment, fetchChecklistTemplates, fetchProjects, linkSoftwareToCustomer, generateCustomerReport, setActiveCustomerId, getActiveCustomerId } from '../api/client'
import LoginIcon from '@mui/icons-material/Login'
import { formatDateTime } from '../utils'

/**
 * 客户详情（客户维度重构 P1）：
 * - 客户基础信息；
 * - 软件列表（技术评估对象，逐软件扫描/综合报告）+ 登记已有软件；
 * - 客户级管理评估（scope=CUSTOMER，按客户只做一次）；
 * - 整体报告生成入口（P2）。
 */
export default function CustomerDetail() {
  const { customerId: id } = useParams()

  // R4 角色 gate：管理评估为管理侧写入口，仅 ADMIN 可见（后端另有判权）
  const isAdmin = (() => {
    try {
      return String(JSON.parse(localStorage.getItem('user') || '{}').role || '').toLowerCase() === 'admin'
    } catch {
      return false
    }
  })()   // 路由参数名 :customerId（修复：解构名不一致导致 id 恒 undefined）
  const navigate = useNavigate()
  const [customer, setCustomer] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  // 登记软件
  const [linkOpen, setLinkOpen] = useState(false)
  const [projects, setProjects] = useState([])
  const [selectedProject, setSelectedProject] = useState('')
  const [linkError, setLinkError] = useState('')

  // 整体报告（P2）
  const [reportSubmitting, setReportSubmitting] = useState(false)
  const [reportMsg, setReportMsg] = useState('')

  const handleGenerateReport = async () => {
    setReportSubmitting(true)
    setReportMsg('')
    try {
      const result = await generateCustomerReport(id, {})
      setReportMsg(`已生成整体报告（报告 #${result.reportId}），可在报告中心下载`)
      setReportSubmitting(false)
      navigate('/reports')
    } catch (err) {
      setReportMsg(err.message || '生成整体报告失败')
      setReportSubmitting(false)
    }
  }

  // 发起客户级管理评估
  const [assessOpen, setAssessOpen] = useState(false)
  const [templates, setTemplates] = useState([])
  const [selectedVersion, setSelectedVersion] = useState('')
  const [assessName, setAssessName] = useState('')
  // 被评估方：默认自动带自客户档案（可覆盖），不再仅隐式填名称
  const [assessOrg, setAssessOrg] = useState('')
  const [assessError, setAssessError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const load = () => {
    setLoading(true)
    fetchCustomer(id).then(data => setCustomer(data))
      .catch(err => setError(err.message || '加载客户失败'))
      .finally(() => setLoading(false))
  }

  useEffect(() => { load() }, [id])

  const openLink = () => {
    setLinkOpen(true)
    setLinkError('')
    fetchProjects().then(data => setProjects((data || []).filter(p => p.customerId !== Number(id))))
      .catch(err => setLinkError(err.message || '加载软件失败'))
  }

  const handleLink = async () => {
    if (!selectedProject) { setLinkError('请选择软件'); return }
    setSubmitting(true)
    try {
      await linkSoftwareToCustomer(id, selectedProject)
      setLinkOpen(false)
      load()
    } catch (err) {
      setLinkError(err.message || '登记失败')
    } finally {
      setSubmitting(false)
    }
  }

  const openAssessment = () => {
    setAssessOpen(true)
    setAssessError('')
    setAssessOrg(customer?.name || '')   // 自动带自客户档案，表单可覆盖
    // 契约对齐后端 listTemplates：扁平结构 latestVersion（无 versions 数组）；
    // 未上传其他模板时，内置"供应链安全检查表"已发布版本会自然出现在下拉中
    fetchChecklistTemplates().then(data => {
      const released = []
      for (const t of (Array.isArray(data) ? data : data?.items || [])) {
        const latest = t.latestVersion
        if (latest && String(latest.status || '').toUpperCase() === 'RELEASED') {
          released.push({
            versionId: latest.versionId,
            label: `${t.name} · v${latest.versionNo}（${latest.itemCount ?? 0} 条）`,
          })
        }
      }
      setTemplates(released)
      if (!released.length) {
        setAssessError('暂无已发布的检查表模板版本——请先到「检查表评估 → 模板中心」上传/发布')
      }
    }).catch(err => setAssessError(err.message || '加载模板失败'))
  }

  const handleAssessment = async () => {
    if (!selectedVersion) { setAssessError('请选择已发布的检查表模板版本'); return }
    setSubmitting(true)
    setAssessError('')
    try {
      const result = await createChecklistAssessment({
        scope: 'CUSTOMER',
        customerId: Number(customer?.id ?? id),
        templateVersionId: Number(selectedVersion),
        name: assessName || `${customer?.name || '客户'} 管理评估`,
        assessorOrg: assessOrg.trim() || customer?.name || '',
      })
      setAssessOpen(false)
      navigate(`/checklist/assessments/${result.assessmentId}`)
    } catch (err) {
      setAssessError(err.message || '创建管理评估失败')
    } finally {
      setSubmitting(false)
    }
  }

  if (loading) return <Typography sx={{ color: 'text.secondary' }}>加载中…</Typography>
  if (error && !customer) return <Alert severity="error">{error}</Alert>
  if (!customer) return null

  return (
    <Box>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 2 }}>
        <Button size="small" startIcon={<ArrowBackIcon />} onClick={() => navigate('/customers')} sx={{ textTransform: 'none' }}>返回</Button>
        <Typography variant="h5" sx={{ fontWeight: 600 }}>{customer.name}</Typography>
        <Chip label={customer.code} size="small" variant="outlined" />
        <Chip label={customer.industry || '未设行业'} size="small" variant="outlined" />
        {/* 进入客户视图：激活全局客户上下文，六大中心/仪表板/风险中心随此客户过滤 */}
        <Button
          size="small"
          variant={getActiveCustomerId() === String(id) ? 'contained' : 'outlined'}
          color="success"
          startIcon={<LoginIcon />}
          onClick={() => { setActiveCustomerId(id); navigate('/') }}
          sx={{ textTransform: 'none', ml: 'auto' }}
          data-testid="enter-customer-view"
        >
          {getActiveCustomerId() === String(id) ? '当前客户视角' : '进入客户视图'}
        </Button>
      </Box>

      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}

      {/* 网络安全检查单位信息（V22 客户档案扩展）：报告概况章同源 */}
      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>单位信息（网络安全检查）</Typography>
          <Grid container spacing={2}>
            {[
              ['统一社会信用代码', customer.creditCode],
              ['单位性质', customer.orgType],
              ['联系人手机号', customer.contactPhone],
              ['联系人邮箱', customer.contactEmail],
              ['单位地址', customer.address],
              ['数据安全级别', customer.securityLevel],
            ].map(([label, value]) => (
              <Grid item xs={12} sm={6} md={4} key={label}>
                <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block' }}>{label}</Typography>
                <Typography variant="body2" sx={{ fontWeight: 500 }}>{value || '--'}</Typography>
              </Grid>
            ))}
          </Grid>
          {!customer.creditCode && !customer.orgType && !customer.address && (
            <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 1 }}>
              提示：以上字段可在客户中心“新建客户”或后续编辑中补录
            </Typography>
          )}
        </CardContent>
      </Card>

      <Grid container spacing={2}>
        <Grid item xs={12} md={7}>
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
                <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>软件（技术评估对象）</Typography>
                <Box sx={{ display: 'flex', gap: 1 }}>
                  <Button size="small" startIcon={<AddIcon />} onClick={() => navigate(`/projects?customerId=${id}`)} sx={{ textTransform: 'none' }}>新建项目</Button>
                  <Button size="small" startIcon={<AddIcon />} onClick={openLink} sx={{ textTransform: 'none' }}>登记已有软件</Button>
                </Box>
              </Box>
              <TableContainer>
                <Table size="small">
                  <TableHead>
                    <TableRow>
                      <TableCell sx={{ fontWeight: 600 }}>软件名称</TableCell>
                      <TableCell sx={{ fontWeight: 600 }}>供应商</TableCell>
                      <TableCell sx={{ fontWeight: 600 }}>最近扫描</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {(customer.softwares || []).length === 0 && (
                      <TableRow><TableCell colSpan={3} align="center" sx={{ py: 3, color: 'text.secondary' }}>
                        还没有登记软件——客户下有软件才能做技术评估与整体报告
                      </TableCell></TableRow>
                    )}
                    {(customer.softwares || []).map(s => (
                      <TableRow key={s.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/projects/${s.id}`)}>
                        <TableCell><Typography variant="body2" sx={{ fontWeight: 500 }}>{s.name}</Typography></TableCell>
                        <TableCell><Typography variant="body2" sx={{ fontSize: 13 }}>{s.supplierName || '--'}</Typography></TableCell>
                        <TableCell>
                          <Chip label={s.lastScanStatus || '未扫描'} size="small" variant="outlined" sx={{ fontSize: 11 }} />
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TableContainer>
            </CardContent>
          </Card>

          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
                <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
                  管理评估（按客户一次，覆盖全部软件）
                </Typography>
                {isAdmin && (
                  <Button size="small" variant="contained" startIcon={<AddIcon />} onClick={openAssessment} sx={{ textTransform: 'none' }}>
                    发起管理评估
                  </Button>
                )}
              </Box>
              <TableContainer>
                <Table size="small">
                  <TableHead>
                    <TableRow>
                      <TableCell sx={{ fontWeight: 600 }}>评估名称</TableCell>
                      <TableCell sx={{ fontWeight: 600 }}>状态</TableCell>
                      <TableCell sx={{ fontWeight: 600 }}>覆盖软件数</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {(customer.assessments || []).length === 0 && (
                      <TableRow><TableCell colSpan={3} align="center" sx={{ py: 3, color: 'text.secondary' }}>暂无管理评估</TableCell></TableRow>
                    )}
                    {(customer.assessments || []).map(a => (
                      <TableRow key={a.assessmentId} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/checklist/assessments/${a.assessmentId}`)}>
                        <TableCell><Typography variant="body2" sx={{ fontWeight: 500 }}>{a.name}</Typography></TableCell>
                        <TableCell><Chip label={a.status} size="small" variant="outlined" sx={{ fontSize: 11 }} /></TableCell>
                        <TableCell><Typography variant="body2">{a.softwareCount}</Typography></TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TableContainer>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={5}>
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>客户信息</Typography>
              <Typography variant="body2">联系人：{customer.contact || '--'}</Typography>
              <Typography variant="body2">行业：{customer.industry || '--'}</Typography>
              <Typography variant="body2">创建时间：{formatDateTime(customer.createdAt)}</Typography>
              {customer.description && <Typography variant="body2" sx={{ mt: 1, color: 'text.secondary' }}>{customer.description}</Typography>}
            </CardContent>
          </Card>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>整体报告</Typography>
              <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                客户级整体报告：多软件技术评估摘要 + 管理评估详情（14 模块）+ 客户综合判定
                + 跨软件整改清单。无管理评估时降级为纯技术汇总（标注“管理评估未开展”）。
              </Typography>
              <Button variant="contained" onClick={handleGenerateReport}
                disabled={reportSubmitting}
                sx={{ mt: 1, textTransform: 'none' }}>
                {reportSubmitting ? '生成中…' : '生成整体报告'}
              </Button>
              {reportMsg && <Alert severity={reportMsg.startsWith('已') ? 'success' : 'error'} sx={{ mt: 1 }}>{reportMsg}</Alert>}
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* 登记软件 */}
      <Dialog open={linkOpen} onClose={() => setLinkOpen(false)} maxWidth="xs" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>登记已有软件</DialogTitle>
        <DialogContent>
          {linkError && <Alert severity="error" sx={{ mb: 2 }}>{linkError}</Alert>}
          <FormControl fullWidth size="small" sx={{ mt: 1 }}>
            <InputLabel>选择软件</InputLabel>
            <Select label="选择软件" value={selectedProject} onChange={e => setSelectedProject(e.target.value)}>
              {projects.map(p => <MenuItem key={p.id} value={p.id}>{p.name}</MenuItem>)}
            </Select>
          </FormControl>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setLinkOpen(false)} sx={{ textTransform: 'none' }}>取消</Button>
          <Button variant="contained" onClick={handleLink} disabled={submitting || !selectedProject} sx={{ textTransform: 'none' }}>登记</Button>
        </DialogActions>
      </Dialog>

      {/* 发起管理评估 */}
      <Dialog open={assessOpen} onClose={() => setAssessOpen(false)} maxWidth="xs" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>发起客户级管理评估</DialogTitle>
        <DialogContent>
          {assessError && <Alert severity="error" sx={{ mb: 2 }}>{assessError}</Alert>}
          <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mb: 1 }}>
            管理评估按客户只做一次：事实取客户下全部软件的并集口径（发现/组件/SBOM/扫描计数求和）。
          </Typography>
          <FormControl fullWidth size="small" sx={{ mt: 1 }}>
            <InputLabel>检查表模板版本（已发布）</InputLabel>
            <Select label="检查表模板版本（已发布）" value={selectedVersion} onChange={e => setSelectedVersion(e.target.value)}>
              {templates.map(t => <MenuItem key={t.versionId} value={t.versionId}>{t.label}</MenuItem>)}
            </Select>
          </FormControl>
          <TextField
            fullWidth size="small" label="被评估方（自动带自客户档案，可覆盖）" sx={{ mt: 2, mb: 2 }}
            value={assessOrg} onChange={e => setAssessOrg(e.target.value)}
            helperText={customer?.industry ? `来自客户档案：${customer.name}${customer.industry ? ' · ' + customer.industry : ''}` : '来自客户档案'}
          />
          <TextField fullWidth size="small" label="评估名称（留空自动命名）" sx={{ mb: 2 }}
            value={assessName} onChange={e => setAssessName(e.target.value)} />
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setAssessOpen(false)} sx={{ textTransform: 'none' }}>取消</Button>
          <Button variant="contained" onClick={handleAssessment} disabled={submitting || !selectedVersion} sx={{ textTransform: 'none' }}>
            {submitting ? '创建中…' : '创建评估'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}
