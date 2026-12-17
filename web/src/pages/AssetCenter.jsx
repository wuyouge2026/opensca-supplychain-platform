import React, { useCallback, useEffect, useRef, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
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
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import FormControl from '@mui/material/FormControl'
import InputLabel from '@mui/material/InputLabel'
import MenuItem from '@mui/material/MenuItem'
import Select from '@mui/material/Select'
import Stack from '@mui/material/Stack'
import SearchIcon from '@mui/icons-material/Search'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import AddIcon from '@mui/icons-material/Add'
import CloudUploadIcon from '@mui/icons-material/CloudUpload'
import { RISK_COLORS, exportCsv } from '../utils'
import {
  createObjectScan,
  deleteAsset,
  fetchAssets,
  fetchProjects,
  submitScan,
  updateAsset,
  uploadFileDirect,
  upsertAsset,
} from '../api/client'
import { useActiveCustomer } from '../hooks/useActiveCustomer'
import { usePermissions } from '../hooks/usePermissions'
import { Permission } from '../access/permissions'

/**
 * 统计许可证分布供「许可证分析」弹窗使用。
 *
 * @param assets 归一化后的资产列表
 * @returns 按组件数降序的许可证统计
 */
export function summarizeLicenses(assets) {
  const buckets = new Map()
  for (const asset of assets || []) {
    const key = !asset.license || asset.license === '--' ? '未声明' : String(asset.license)
    const item = buckets.get(key) || { license: key, components: 0, vulns: 0, critical: 0 }
    item.components += 1
    item.vulns += Number(asset.vulns) || 0
    item.critical += Number(asset.critical) || 0
    buckets.set(key, item)
  }
  return [...buckets.values()].sort((a, b) => b.components - a.components || a.license.localeCompare(b.license))
}

/** 类型/关键度枚举的中文标签；未知值原样返回，避免静默吞掉后端新枚举。 */
const ASSET_TYPE_LABELS = {
  COMPONENT: '组件',
  SYSTEM: '信息系统',
  APPLICATION: '应用',
  SERVICE: '服务',
  OTHER: '其他',
}

const CRITICALITY_LABELS = {
  CRITICAL: '严重',
  HIGH: '高',
  MEDIUM: '中',
  LOW: '低',
}

const CRITICALITY_COLOR_KEYS = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
}

function assetTypeLabel(value) {
  return ASSET_TYPE_LABELS[value] || value || '--'
}

function criticalityLabel(value) {
  return CRITICALITY_LABELS[value] || value || '--'
}

function normalizeAsset(asset) {
  return {
    id: asset.id || asset.asset_id || `${asset.name || 'asset'}:${asset.version || ''}:${asset.ecosystem || ''}`,
    projectId: asset.projectId ?? asset.project_id ?? null,
    name: asset.name || asset.component_name || '--',
    version: asset.version || asset.component_version || '--',
    ecosystem: asset.ecosystem || '其他',
    purl: asset.purl || '',
    vulns: asset.vulns ?? asset.findings_count ?? 0,
    critical: asset.critical ?? asset.critical_count ?? 0,
    score: Math.round(asset.score ?? asset.risk_score ?? 0),
    license: asset.license || asset.license_name || asset.license_spdx_id || '--',
    assetType: asset.assetType || 'COMPONENT',
    criticality: asset.criticality || 'MEDIUM',
    owner: asset.owner || '',
  }
}

/**
 * 新建/编辑资产的空表单。字段与后端 `AssetController.UpsertAssetRequest` 一一对应
 * （projectId / name / version / ecosystem / purl / license / assetType / criticality / owner）。
 *
 * 为什么 projectId 必填：资产行的可见性、租户隔离都挂在项目上（`listAssets` 按
 * `a.project_id` 过滤；`getAsset` 也要求项目属于本租户）。不选项目建出来的资产
 * 落库后任何列表都看不到，等于写了一条不可达数据。
 */
const EMPTY_ASSET_FORM = {
  projectId: '',
  name: '',
  version: '',
  ecosystem: '',
  purl: '',
  license: '',
  assetType: 'COMPONENT',
  criticality: 'MEDIUM',
  owner: '',
}

/** 列表的占位符（'--' / '其他'）回填表单时要还原成空串，否则会把占位符存回后端。 */
function editableValue(value) {
  return value === '--' || value === '其他' ? '' : value || ''
}

export default function AssetCenter() {
  const navigate = useNavigate()
  const customerId = useActiveCustomer()
  // 项目过滤态即 URL（?projectId=）：扫描提交后跳详情页再返回时，过滤态随 URL 恢复
  // ——内存态会因页面卸载丢失，URL 不会。深链 /assets?projectId=N 也能直接过滤。
  const [searchParams, setSearchParams] = useSearchParams()
  const [search, setSearch] = useState('')
  const [assets, setAssets] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [licenseOpen, setLicenseOpen] = useState(false)
  // 建档（2026-12-15）：资产中心此前只读，api/client 里的 upsertAsset/deleteAsset 零调用点。
  const [projects, setProjects] = useState([])
  const [dialogOpen, setDialogOpen] = useState(false)
  const [editingId, setEditingId] = useState(null)
  const [form, setForm] = useState(EMPTY_ASSET_FORM)
  const [submitting, setSubmitting] = useState(false)
  const [formError, setFormError] = useState('')
  const [notice, setNotice] = useState('')
  // ── 项目过滤（2026-12-17 资产梳理导航重构 B2）──
  // 后端 AssetController.list 只有 customerId 参数（无 projectId），spring-api 不在本次
  // 改动范围 → 过滤在客户端做：fetchAssets 仍按 customerId 拉全量（租户隔离口径不变），
  // 选中项目后前端过滤行。'' = 全部项目（原有行为）。
  const urlProjectFilter = searchParams.get('projectId') || ''
  const [projectFilter, setProjectFilterState] = useState(urlProjectFilter)
  // URL → 状态单向同步（深链/返回导航生效）；状态 → URL 只在用户操作时由
  // changeProjectFilter 写入，避免用 replace 掩盖浏览器历史。
  useEffect(() => {
    setProjectFilterState(urlProjectFilter)
  }, [urlProjectFilter])
  const setProjectFilter = (value) => {
    setProjectFilterState(value)
    const next = new URLSearchParams(searchParams)
    if (value) next.set('projectId', value)
    else next.delete('projectId')
    setSearchParams(next, { replace: false })
  }
  // ── 上传制品扫描弹窗（B1）：资产是扫描的产出，盘点入口就地可达 ──
  const [scanDialogOpen, setScanDialogOpen] = useState(false)
  const [scanProjectId, setScanProjectId] = useState('')
  const [scanFile, setScanFile] = useState(null)
  const [scanSubmitting, setScanSubmitting] = useState(false)
  const [scanError, setScanError] = useState('')
  const scanFileInputRef = useRef(null)
  // asset:edit 是后端建档/改/删的实际权限码（AssetController @RequirePermission）。
  // fail-closed：权限未加载或加载失败时不渲染入口，而不是渲染一个点了会 403 的按钮。
  const { has, loading: permissionsLoading } = usePermissions()
  const canEditAsset = !permissionsLoading && has('asset:edit')
  // 上传制品扫描与扫描中心同口径：服务端 POST /api/scans 要 scan:create。
  const canCreateScan = !permissionsLoading && has(Permission.SCAN_CREATE)

  const loadAssets = useCallback(async () => {
    setLoading(true)
    try {
      const data = await fetchAssets({ customerId })
      setAssets((data || []).map(normalizeAsset))
      setError('')
    } catch (err) {
      setError(err.message || '资产数据加载失败')
    } finally {
      setLoading(false)
    }
  }, [customerId])

  useEffect(() => { loadAssets() }, [loadAssets])

  // 新建/编辑弹窗的「所属项目」下拉：资产必须挂在项目下（见 EMPTY_ASSET_FORM 注释）
  useEffect(() => {
    let mounted = true
    fetchProjects({ customerId })
      .then((list) => { if (mounted) setProjects(list || []) })
      .catch(() => { if (mounted) setProjects([]) })
    return () => { mounted = false }
  }, [customerId])

  const openCreate = () => {
    setEditingId(null)
    setForm(EMPTY_ASSET_FORM)
    setFormError('')
    setDialogOpen(true)
  }

  const openEdit = (asset) => {
    setEditingId(asset.id)
    setForm({
      projectId: asset.projectId != null ? String(asset.projectId) : '',
      name: editableValue(asset.name),
      version: editableValue(asset.version),
      ecosystem: editableValue(asset.ecosystem),
      purl: asset.purl || '',
      license: editableValue(asset.license),
      assetType: asset.assetType || 'COMPONENT',
      criticality: asset.criticality || 'MEDIUM',
      owner: asset.owner || '',
    })
    setFormError('')
    setDialogOpen(true)
  }

  const handleSubmit = async () => {
    const name = form.name.trim()
    if (!name) {
      setFormError('请输入资产名称')
      return
    }
    if (!form.projectId) {
      setFormError('请选择所属项目')
      return
    }
    setSubmitting(true)
    setFormError('')
    // 载荷与后端 UpsertAssetRequest 同名同义；空串表示“该字段没有值”
    const payload = {
      projectId: Number(form.projectId),
      name,
      version: form.version.trim(),
      ecosystem: form.ecosystem.trim(),
      purl: form.purl.trim(),
      license: form.license.trim(),
      assetType: form.assetType,
      criticality: form.criticality,
      owner: form.owner.trim(),
    }
    try {
      if (editingId != null) {
        await updateAsset(editingId, payload)
        setNotice(`资产「${name}」已更新`)
      } else {
        await upsertAsset(payload)
        setNotice(`资产「${name}」已创建`)
      }
      setDialogOpen(false)
      await loadAssets()
    } catch (err) {
      // 403（无 asset:edit）等后端拒绝在这里原样展示，不吞成“保存失败”
      setFormError(err.message || '保存失败，请稍后重试')
    } finally {
      setSubmitting(false)
    }
  }

  const handleDelete = async (asset) => {
    if (!window.confirm(`确定删除资产「${asset.name}」？删除后不可恢复。`)) return
    try {
      await deleteAsset(asset.id)
      setNotice(`资产「${asset.name}」已删除`)
      await loadAssets()
    } catch (err) {
      setError(err.message || '删除失败，请稍后重试')
    }
  }

  // ── 上传制品扫描（B1）：与 Scan.jsx 提交路径完全一致 ──
  // 直传通道：uploadFileDirect（预签名 PUT MinIO，大文件友好）→ createObjectScan（JSON 登记）；
  // 直传失败回退 multipart（submitScan FormData，projectId+file）——两条通道后端都收 projectId。
  // 错误处理同 Scan.jsx：403/归属校验失败直接终止并给出可操作提示，其余展示原文。
  const openScanDialog = () => {
    // 从当前过滤态进入：已选项目时弹窗默认归属该项目（scan-completes-set-filter 闭环的起点）
    setScanProjectId(projectFilter || '')
    setScanFile(null)
    setScanError('')
    setScanDialogOpen(true)
  }

  const handleScanSubmit = async () => {
    if (!scanProjectId) {
      setScanError('请选择所属项目：资产挂在项目下，不选项目扫出的清单无处归属')
      return
    }
    if (!scanFile) {
      setScanError('请选择要扫描的制品文件（源代码压缩包或安装包）')
      return
    }
    setScanSubmitting(true)
    setScanError('')
    let task = null
    try {
      const objectKey = await uploadFileDirect(scanFile)
      task = await createObjectScan({
        projectId: Number(scanProjectId),
        projectName: scanFile.name,
        inputObjectKey: objectKey,
        sourceObjectName: scanFile.name,
        enabledEngines: undefined,
      })
    } catch (err) {
      const status = err?.status || err?.response?.status
      const msg = err?.message || err?.response?.data?.message || ''
      if (status === 403 || msg.includes('归属不一致') || msg.includes('客户视角')) {
        setScanSubmitting(false)
        setScanError(`项目归属校验未通过：${msg}。请切换客户视角，或先在「项目中心」创建该项目。`)
        return
      }
      // 直传失败回退 multipart（Scan.jsx 同款兜底）；回退再失败则把原因留在弹窗里
      try {
        const upload = new FormData()
        upload.append('file', scanFile)
        upload.append('projectId', String(scanProjectId))
        upload.append('projectName', scanFile.name)
        task = await submitScan(upload)
      } catch (fallbackErr) {
        setScanSubmitting(false)
        setScanError(`扫描提交失败：${fallbackErr?.message || '未知错误'}。请稍后重试，或到扫描中心提交。`)
        return
      }
    }
    setScanSubmitting(false)
    setScanDialogOpen(false)
    // 成功闭环（post-scan UX 决策，见 spec）：①项目过滤切到本次扫描的项目——回到本页
    // 立即能按项目看到新盘点出的组件；②跳转 /scans/{id} 看进度/取消。不在本页轮询
    // （资产同步发生在扫描 COMPLETED 之后，轮询时长不可控，详情页已承载进度展示）。
    setProjectFilter(String(task?.projectId ?? scanProjectId))
    setNotice(`扫描任务 #${task?.id ?? '?'} 已创建，正在扫描；完成后资产清单会出现在所选项目下`)
    navigate(`/scans/${task?.id ?? ''}`)
  }

  // 过滤链：客户范围由 fetchAssets 的 customerId 保证（服务端），项目范围在客户端过滤。
  const filtered = assets.filter((a) => {
    if (search && !a.name.toLowerCase().includes(search.toLowerCase())) return false
    if (projectFilter && String(a.projectId) !== String(projectFilter)) return false
    return true
  })

  const licenseSummary = summarizeLicenses(filtered)

  const handleExportCsv = () => {
    const headers = ['组件名称', '版本', '生态', '漏洞总数', '严重漏洞', '风险评分', '许可证']
    const rows = filtered.map((a) => [a.name, a.version, a.ecosystem, a.vulns, a.critical, a.score, a.license])
    exportCsv(`opensca-assets-${new Date().toISOString().slice(0, 10)}.csv`, headers, rows)
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2.5 }}>
        <Typography variant="h4" sx={{ fontWeight: 600 }}>资产中心</Typography>
        <Stack direction="row" spacing={1.5}>
          {canCreateScan ? (
            <Button
              variant="outlined"
              startIcon={<CloudUploadIcon />}
              aria-label="asset-scan-upload"
              data-testid="asset-scan-upload"
              onClick={openScanDialog}
              sx={{ textTransform: 'none', borderRadius: 6 }}
            >
              上传制品扫描
            </Button>
          ) : null}
          {canEditAsset ? (
            <Button
              variant="contained"
              startIcon={<AddIcon />}
              aria-label="asset-create-open"
              onClick={openCreate}
              sx={{ textTransform: 'none', borderRadius: 6 }}
            >
              新建资产
            </Button>
          ) : null}
        </Stack>
      </Box>

      {notice ? (
        <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>
      ) : null}
      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent sx={{ py: 1.5, '&:last-child': { pb: 1.5 }, px: 2.5 }}>
          <Grid container spacing={2} alignItems="center">
            <Grid item xs={12} sm={6}>
              <TextField fullWidth size="small" placeholder="搜索组件名称..." value={search} onChange={(e) => setSearch(e.target.value)}
                InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ fontSize: 18, color: '#8c8c8c' }} /></InputAdornment> }} />
            </Grid>
            <Grid item xs={6} sm={3}>
              {/* 项目过滤（B2）：客户范围由 fetchAssets 的 customerId 在服务端保证，
                  项目范围在这里收窄。'' = 全部项目（改造前的默认行为）。 */}
              <FormControl fullWidth size="small">
                <InputLabel id="asset-project-filter-label">项目过滤</InputLabel>
                <Select
                  labelId="asset-project-filter-label"
                  label="项目过滤"
                  value={projectFilter}
                  data-testid="asset-project-filter"
                  onChange={(e) => setProjectFilter(e.target.value)}
                >
                  <MenuItem value="">全部项目</MenuItem>
                  {projects.map((project) => (
                    <MenuItem key={project.id} value={String(project.id)}>
                      {`#${project.id} · ${project.name || '未命名项目'}`}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={6} sm={1.5}>
              <Button fullWidth variant="outlined" startIcon={<FileDownloadIcon />} aria-label="asset-export-csv" onClick={handleExportCsv} sx={{ textTransform: 'none', borderRadius: 6 }}>导出 CSV</Button>
            </Grid>
            <Grid item xs={6} sm={1.5}>
              <Button fullWidth variant="outlined" aria-label="asset-license-analysis" onClick={() => setLicenseOpen(true)} sx={{ textTransform: 'none', borderRadius: 6 }}>许可证分析</Button>
            </Grid>
          </Grid>
        </CardContent>
      </Card>
      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>组件名称</TableCell>
                <TableCell>版本</TableCell>
                <TableCell>生态</TableCell>
                <TableCell>类型</TableCell>
                <TableCell>关键度</TableCell>
                <TableCell>负责人</TableCell>
                <TableCell>漏洞总数</TableCell>
                <TableCell>严重漏洞</TableCell>
                <TableCell>风险评分</TableCell>
                <TableCell>许可证</TableCell>
                <TableCell align="center">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {loading && (
                <TableRow>
                  <TableCell colSpan={11} align="center" sx={{ py: 4 }}>
                    <CircularProgress size={24} />
                  </TableCell>
                </TableRow>
              )}
              {!loading && error && (
                <TableRow>
                  <TableCell colSpan={11}>
                    <Alert severity="error">{error}</Alert>
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={11} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                    暂无资产数据
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && filtered.map((a) => {
                const riskLevel = a.score >= 80 ? 'critical' : a.score >= 60 ? 'high' : a.score >= 30 ? 'medium' : 'low'
                const rc = RISK_COLORS[riskLevel] || {}
                const cc = RISK_COLORS[CRITICALITY_COLOR_KEYS[a.criticality]] || RISK_COLORS.none
                return (
                  <TableRow key={a.id} hover sx={{ cursor: 'pointer' }} onClick={() => navigate(`/assets/${a.id}`)}>
                    <TableCell><Typography variant="body2" sx={{ fontWeight: 500 }}>{a.name}</Typography></TableCell>
                    <TableCell><Typography variant="caption">{a.version}</Typography></TableCell>
                    <TableCell><Chip label={a.ecosystem} size="small" variant="outlined" sx={{ fontSize: 11 }} /></TableCell>
                    <TableCell><Chip label={assetTypeLabel(a.assetType)} size="small" variant="outlined" sx={{ fontSize: 11 }} /></TableCell>
                    <TableCell><Chip label={criticalityLabel(a.criticality)} size="small" sx={{ bgcolor: cc.bg, color: cc.text, fontWeight: 600, fontSize: 11 }} /></TableCell>
                    <TableCell><Typography variant="caption">{a.owner || '--'}</Typography></TableCell>
                    <TableCell><Typography sx={{ fontWeight: 600, color: a.vulns > 5 ? '#F5222D' : 'inherit' }}>{a.vulns}</Typography></TableCell>
                    <TableCell><Typography sx={{ fontWeight: 700, color: a.critical > 0 ? '#F5222D' : 'inherit' }}>{a.critical}</Typography></TableCell>
                    <TableCell><Chip label={a.score} size="small" sx={{ bgcolor: rc.bg, color: rc.text, fontWeight: 600, fontSize: 12 }} /></TableCell>
                    <TableCell><Typography variant="caption">{a.license}</Typography></TableCell>
                    <TableCell align="center">
                      <Stack direction="row" spacing={0.5} justifyContent="center">
                        <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                          onClick={(e) => { e.stopPropagation(); navigate(`/assets/${a.id}`) }}>
                          详情
                        </Button>
                        {canEditAsset ? (
                          <>
                            <Button size="small" variant="outlined" aria-label="asset-edit"
                              sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                              onClick={(e) => { e.stopPropagation(); openEdit(a) }}>
                              编辑
                            </Button>
                            <Button size="small" color="error" variant="outlined" aria-label="asset-delete"
                              sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                              onClick={(e) => { e.stopPropagation(); handleDelete(a) }}>
                              删除
                            </Button>
                          </>
                        ) : null}
                      </Stack>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      {/* 上传制品扫描（B1）：提交路径与 Scan.jsx 完全一致（直传 → multipart 回退）。
          成功后跳 /scans/{id} 看进度，项目过滤切到本次扫描的项目——回到本页即可按项目
          看到新盘点出的组件（post-scan UX 决策，见 spec）。 */}
      <Dialog open={scanDialogOpen} onClose={() => !scanSubmitting && setScanDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>上传制品扫描</DialogTitle>
        <DialogContent>
          {scanError && <Alert severity="error" sx={{ mb: 2 }} data-testid="asset-scan-error">{scanError}</Alert>}
          <FormControl fullWidth size="small" sx={{ mt: 1, mb: 2 }}>
            <InputLabel id="asset-scan-project-label">所属项目</InputLabel>
            <Select
              labelId="asset-scan-project-label"
              label="所属项目"
              value={scanProjectId}
              onChange={(e) => setScanProjectId(e.target.value)}
            >
              {projects.map((project) => (
                <MenuItem key={project.id} value={String(project.id)}>
                  {`#${project.id} · ${project.name || '未命名项目'}`}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
          <Box
            onClick={() => scanFileInputRef.current?.click()}
            sx={{
              border: '2px dashed #ccc',
              borderRadius: 2,
              p: 3,
              textAlign: 'center',
              cursor: 'pointer',
              '&:hover': { borderColor: '#2563eb', bgcolor: '#f0f7ff' },
            }}
          >
            <CloudUploadIcon sx={{ fontSize: 40, color: '#bbb', mb: 1 }} />
            <Typography variant="body2" sx={{ color: 'text.secondary' }}>
              {scanFile ? scanFile.name : '点击选择源代码压缩包或安装包（.zip / .tar.gz / .jar / .exe 等）'}
            </Typography>
            <input
              ref={scanFileInputRef}
              type="file"
              hidden
              onChange={(event) => {
                const file = event.target.files?.[0] || null
                if (file && file.size > 200 * 1024 * 1024) {
                  // 与聊天附件通道同值（200MB）：multipart 通道上限，超限提前拦截给出可读提示；
                  // 更大的制品请走扫描中心直传通道（预签名 PUT，不经过本对话框）。
                  setScanError(`制品超过大小上限 200MB（当前 ${(file.size / (1024 * 1024)).toFixed(1)} MB）；大文件请到扫描中心使用直传通道上传`)
                  setScanFile(null)
                  return
                }
                setScanError('')
                setScanFile(file)
              }}
            />
          </Box>
          <Typography sx={{ mt: 1.5, fontSize: 12.5, color: 'text.secondary' }}>
            提交后自动跳转扫描详情页查看进度；扫描完成并同步后，资产清单会出现在所选项目下。
          </Typography>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setScanDialogOpen(false)} disabled={scanSubmitting} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            variant="contained"
            data-testid="asset-scan-submit"
            onClick={handleScanSubmit}
            disabled={scanSubmitting}
            sx={{ textTransform: 'none', borderRadius: 2 }}
          >
            {scanSubmitting ? '提交中…' : '开始扫描'}
          </Button>
        </DialogActions>
      </Dialog>

      {/* 许可证分析：基于当前列表数据现场统计，不额外取数 */}
      <Dialog open={licenseOpen} onClose={() => setLicenseOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>许可证分析</DialogTitle>
        <DialogContent>
          {licenseSummary.length === 0 ? (
            <Typography sx={{ py: 2, color: 'text.secondary' }}>当前列表没有可分析的组件。</Typography>
          ) : (
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>许可证</TableCell>
                  <TableCell align="right">组件数</TableCell>
                  <TableCell align="right">漏洞数</TableCell>
                  <TableCell align="right">严重漏洞</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {licenseSummary.map((row) => (
                  <TableRow key={row.license}>
                    <TableCell>{row.license}</TableCell>
                    <TableCell align="right">{row.components}</TableCell>
                    <TableCell align="right">{row.vulns}</TableCell>
                    <TableCell align="right">{row.critical}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          <Typography sx={{ mt: 1.5, fontSize: 12.5, color: 'text.secondary' }}>
            统计口径：当前筛选后的 {filtered.length} 个组件；许可证合规判定以合规中心为准。
          </Typography>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setLicenseOpen(false)} sx={{ textTransform: 'none' }}>关闭</Button>
        </DialogActions>
      </Dialog>

      {/* 新建/编辑资产：字段与后端 POST /api/assets（UpsertAssetRequest）一一对应 */}
      <Dialog open={dialogOpen} onClose={() => !submitting && setDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>{editingId != null ? '编辑资产' : '新建资产'}</DialogTitle>
        <DialogContent>
          {formError && <Alert severity="error" sx={{ mb: 2 }}>{formError}</Alert>}
          <FormControl fullWidth size="small" sx={{ mt: 1, mb: 2 }}>
            <InputLabel id="asset-project-label">所属项目</InputLabel>
            <Select
              labelId="asset-project-label"
              label="所属项目"
              value={form.projectId}
              onChange={(e) => setForm({ ...form, projectId: e.target.value })}
            >
              {projects.map((project) => (
                <MenuItem key={project.id} value={String(project.id)}>
                  {`#${project.id} · ${project.name || '未命名项目'}`}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
          <TextField
            autoFocus fullWidth required size="small" label="资产名称" sx={{ mb: 2 }}
            value={form.name}
            onChange={(e) => setForm({ ...form, name: e.target.value })}
          />
          <TextField
            fullWidth size="small" label="版本" sx={{ mb: 2 }}
            value={form.version}
            onChange={(e) => setForm({ ...form, version: e.target.value })}
          />
          <TextField
            fullWidth size="small" label="生态" helperText="如 npm / Maven / PyPI" sx={{ mb: 2 }}
            value={form.ecosystem}
            onChange={(e) => setForm({ ...form, ecosystem: e.target.value })}
          />
          <FormControl fullWidth size="small" sx={{ mb: 2 }}>
            <InputLabel id="asset-type-label">资产类型</InputLabel>
            <Select
              labelId="asset-type-label"
              label="资产类型"
              value={form.assetType}
              onChange={(e) => setForm({ ...form, assetType: e.target.value })}
            >
              {Object.entries(ASSET_TYPE_LABELS).map(([value, label]) => (
                <MenuItem key={value} value={value}>{label}</MenuItem>
              ))}
            </Select>
          </FormControl>
          <FormControl fullWidth size="small" sx={{ mb: 2 }}>
            <InputLabel id="asset-criticality-label">关键度</InputLabel>
            <Select
              labelId="asset-criticality-label"
              label="关键度"
              value={form.criticality}
              onChange={(e) => setForm({ ...form, criticality: e.target.value })}
            >
              {Object.entries(CRITICALITY_LABELS).map(([value, label]) => (
                <MenuItem key={value} value={value}>{label}</MenuItem>
              ))}
            </Select>
          </FormControl>
          <TextField
            fullWidth size="small" label="负责人" helperText="可留空，最多 120 字符" sx={{ mb: 2 }}
            inputProps={{ maxLength: 120 }}
            value={form.owner}
            onChange={(e) => setForm({ ...form, owner: e.target.value })}
          />
          <TextField
            fullWidth size="small" label="PURL" helperText="package URL，可留空" sx={{ mb: 2 }}
            value={form.purl}
            onChange={(e) => setForm({ ...form, purl: e.target.value })}
          />
          <TextField
            fullWidth size="small" label="许可证" helperText="SPDX ID，如 MIT / Apache-2.0"
            value={form.license}
            onChange={(e) => setForm({ ...form, license: e.target.value })}
          />
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setDialogOpen(false)} disabled={submitting} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            variant="contained"
            aria-label="asset-form-submit"
            onClick={handleSubmit}
            disabled={submitting}
            sx={{ textTransform: 'none', borderRadius: 2 }}
          >
            {submitting ? '保存中…' : '保存'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}
