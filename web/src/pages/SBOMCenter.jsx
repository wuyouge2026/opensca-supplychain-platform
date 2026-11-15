import React, { useCallback, useEffect, useState } from 'react';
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
import CircularProgress from '@mui/material/CircularProgress'
import Alert from '@mui/material/Alert'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import TextField from '@mui/material/TextField'
import MenuItem from '@mui/material/MenuItem'
import VisibilityIcon from '@mui/icons-material/Visibility'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import AddIcon from '@mui/icons-material/Add'
import { fetchSbomProjects, downloadWithAuth, uploadSbom, fetchProjects } from '../api/client';
import { useActiveCustomer } from '../hooks/useActiveCustomer';
import { severityLabel, severityColor } from '../utils';

/**
 * 读取本地 SBOM 文件并做最小校验。
 *
 * 为什么在前端先校验：后端 POST /api/sbom 直接存文档，格式错误的内容一旦入库
 * 后续组件/许可证解析会全部失败，因此在入口处就把明显不对的文件挡掉。
 *
 * @param file 用户选择的文件
 * @returns 解析后的 SBOM 文档
 */
export async function readSbomFile(file) {
  if (!file) throw new Error('请先选择 SBOM 文件')
  const text = await file.text()
  let document
  try {
    document = JSON.parse(text)
  } catch {
    throw new Error('文件不是合法的 JSON，请选择扫描产出的 SBOM JSON')
  }
  if (!document || typeof document !== 'object') {
    throw new Error('SBOM 内容格式不正确')
  }
  const hasComponents = Array.isArray(document.components) && document.components.length > 0
  if (!hasComponents) {
    throw new Error('未找到 components 字段，不是有效的 CycloneDX SBOM')
  }
  return document
}

export default function SBOMCenter() {
  const navigate = useNavigate()
  const [sboms, setSboms] = useState([])
  const [loading, setLoading] = useState(true)
  const [projects, setProjects] = useState([])
  const [createOpen, setCreateOpen] = useState(false)
  const [form, setForm] = useState({ projectId: '', format: 'cyclonedx' })
  const [file, setFile] = useState(null)
  const [submitting, setSubmitting] = useState(false)
  const [formError, setFormError] = useState('')
  const [notice, setNotice] = useState('')

  const customerId = useActiveCustomer()

  const loadSboms = useCallback(async () => {
    try {
      const data = await fetchSbomProjects({ customerId })
      if (data) setSboms(data)
    } finally {
      setLoading(false)
    }
  }, [customerId])

  useEffect(() => { loadSboms() }, [loadSboms])

  const openCreate = async () => {
    setForm({ projectId: '', format: 'cyclonedx' })
    setFile(null)
    setFormError('')
    setCreateOpen(true)
    try {
      const list = await fetchProjects()
      setProjects(list || [])
    } catch {
      // 项目列表拉不到不阻断弹窗：但提交时会因为没选项目而被拦住，不会写出孤立 SBOM 记录
      setProjects([])
    }
  }

  const handleGenerate = async () => {
    setSubmitting(true)
    setFormError('')
    try {
      const document = await readSbomFile(file)
      // 后端在 projectId 缺省时会写入 project_id=NULL 的孤立记录，且随后 getSbom() 按项目做
      // 租户过滤读不回来（表现为 404「SBOM 记录不存在」），因此项目必须作为必选项拦住。
      if (!form.projectId) throw new Error('请选择关联项目（SBOM 属于项目资产）')
      const format = form.format || (document.bomFormat || 'cyclonedx').toLowerCase()
      const created = await uploadSbom({
        projectId: Number(form.projectId),
        format,
        sbom: document,
      })
      setCreateOpen(false)
      setNotice(`SBOM 已登记（${created?.components ?? document.components.length} 个组件）`)
      await loadSboms()
    } catch (err) {
      setFormError(err.message || 'SBOM 登记失败，请稍后重试')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Typography variant="h5" sx={{ fontWeight: 600 }}>SBOM 中心</Typography>
        <Button
          variant="contained"
          startIcon={<AddIcon />}
          aria-label="sbom-create-open"
          onClick={openCreate}
          sx={{ textTransform: 'none' }}
        >
          生成 SBOM
        </Button>
      </Box>

      {notice && <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>}

      {loading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}>
          <CircularProgress />
        </Box>
      ) : (
      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ fontWeight: 600 }}>项目名称</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>SBOM 版本</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>生成时间</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>组件数量</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>风险等级</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {sboms.map((sbom, i) => (
                <TableRow key={sbom.id || i} sx={{ '&:hover': { bgcolor: '#f8fafc' } }}>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>{sbom.project}</Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontSize: 13 }}>{sbom.version}</Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontSize: 13 }}>{sbom.generated}</Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 500, color: '#2563eb' }}>{sbom.components}</Typography>
                  </TableCell>
                  <TableCell>
                    <Chip
                      label={severityLabel[sbom.level]}
                      size="small"
                      sx={{ bgcolor: severityColor[sbom.level], color: '#fff', fontSize: 11, fontWeight: 500 }}
                    />
                  </TableCell>
                  <TableCell>
                    <Box sx={{ display: 'flex', gap: 0.5 }}>
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<VisibilityIcon />}
                        sx={{ textTransform: 'none', fontSize: 12 }}
                        onClick={() => navigate(`/sbom/${sbom.id}`)}
                      >
                        查看
                      </Button>
                      <Button
                        size="small"
                        variant="text"
                        startIcon={<FileDownloadIcon />}
                        sx={{ textTransform: 'none', fontSize: 12 }}
                        onClick={() =>
                          downloadWithAuth(
                            `/api/sbom/${sbom.id}/download`,
                            `sbom-${sbom.id}.${sbom.format || 'json'}`,
                          )
                        }
                      >
                        下载
                      </Button>
                    </Box>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
      )}

      {/* 生成 SBOM：把扫描产出的 CycloneDX JSON 登记到项目下（对应后端 POST /api/sbom） */}
      <Dialog open={createOpen} onClose={() => !submitting && setCreateOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>生成 SBOM</DialogTitle>
        <DialogContent>
          {formError && <Alert severity="error" sx={{ mb: 2 }}>{formError}</Alert>}
          <Alert severity="info" sx={{ mb: 2, fontSize: 13 }}>
            选择扫描产出的 CycloneDX SBOM JSON 文件，平台会把它登记到所选项目下，后续可在 SBOM 详情里查看组件与许可证。
          </Alert>
          <TextField
            fullWidth select label="关联项目" size="small" sx={{ mb: 2 }}
            value={form.projectId}
            onChange={(e) => setForm({ ...form, projectId: e.target.value })}
            helperText="必选：SBOM 属于项目资产，服务端按项目做租户归属校验"
          >
            {projects.map((p) => (
              <MenuItem key={p.id} value={p.id}>{p.name || p.id}</MenuItem>
            ))}
          </TextField>
          <TextField
            fullWidth select label="SBOM 格式" size="small" sx={{ mb: 2 }}
            value={form.format}
            onChange={(e) => setForm({ ...form, format: e.target.value })}
          >
            <MenuItem value="cyclonedx">CycloneDX</MenuItem>
            <MenuItem value="json">JSON</MenuItem>
          </TextField>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
            <Button variant="outlined" component="label" aria-label="sbom-file-pick" sx={{ textTransform: 'none', borderRadius: 2 }}>
              选择 SBOM 文件
              <input
                hidden
                type="file"
                accept=".json,application/json"
                aria-label="sbom-file"
                onChange={(e) => setFile(e.target.files?.[0] || null)}
              />
            </Button>
            <Typography sx={{ fontSize: 13, color: 'text.secondary' }}>
              {file ? file.name : '未选择文件'}
            </Typography>
          </Box>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setCreateOpen(false)} disabled={submitting} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            variant="contained"
            aria-label="sbom-create-submit"
            onClick={handleGenerate}
            disabled={submitting}
            sx={{ textTransform: 'none', borderRadius: 2 }}
          >
            {submitting ? '登记中…' : '生成并登记'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}