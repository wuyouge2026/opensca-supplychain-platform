import React, { useCallback, useEffect, useState } from 'react'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import TextField from '@mui/material/TextField'
import MenuItem from '@mui/material/MenuItem'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import { fetchEvidenceSummary, downloadWithAuth, getProjectEvidenceExportUrl } from '../api/client'
import { formatDateTime } from '../utils'

/**
 * 证据中心：按项目打包导出证据。
 *
 * 证据包 = 该项目的报告 + SBOM（平台自产、已落在对象存储里的可复现证据）。
 * 之前这页是写死的假数据（4 条 mock 记录、点不动的导出按钮），现在改成真实清单 +
 * 真实 ZIP 导出（服务端按租户校验归属）。
 */
export default function EvidenceCenter() {
  const [items, setItems] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [exportOpen, setExportOpen] = useState(false)
  const [targetProject, setTargetProject] = useState('')
  const [exporting, setExporting] = useState(false)

  const loadEvidence = useCallback(async () => {
    setLoading(true)
    try {
      const data = await fetchEvidenceSummary()
      setItems(data || [])
      setError('')
    } catch (err) {
      setError(err.message || '证据清单加载失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { loadEvidence() }, [loadEvidence])

  const exportEvidence = async (projectId, projectName) => {
    if (!projectId) return
    setExporting(true)
    setError('')
    try {
      const fileName = `opensca-evidence-${projectId}-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}.zip`
      await downloadWithAuth(getProjectEvidenceExportUrl(projectId), fileName)
      setNotice(`已导出「${projectName || projectId}」的证据包`)
      setExportOpen(false)
    } catch (err) {
      setError(err.message || '导出证据包失败')
    } finally {
      setExporting(false)
    }
  }

  const totalReports = items.reduce((sum, item) => sum + (item.reportCount || 0), 0)
  const totalSboms = items.reduce((sum, item) => sum + (item.sbomCount || 0), 0)

  const openExportDialog = () => {
    setTargetProject(items.length ? String(items[0].projectId) : '')
    setExportOpen(true)
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2.5 }}>
        <Typography variant="h4" sx={{ fontWeight: 600 }}>证据中心</Typography>
        <Button
          variant="contained"
          startIcon={<FileDownloadIcon />}
          aria-label="evidence-export-open"
          onClick={openExportDialog}
          disabled={!items.length}
          sx={{ textTransform: 'none', borderRadius: 6 }}
        >
          导出证据包
        </Button>
      </Box>

      {notice && <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>}

      <Alert severity="info" sx={{ mb: 2, fontSize: 13 }}>
        证据包会把该项目的报告与 SBOM 打成 ZIP（含 manifest.json 记录项目、导出时间与文件清单）。
        当前可导出：{totalReports} 份报告、{totalSboms} 份 SBOM，分布在 {items.length} 个项目下。
      </Alert>

      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>项目</TableCell>
                <TableCell align="center">报告数</TableCell>
                <TableCell align="center">SBOM 数</TableCell>
                <TableCell>最新证据时间</TableCell>
                <TableCell align="center">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {loading && (
                <TableRow>
                  <TableCell colSpan={5} align="center" sx={{ py: 4 }}><CircularProgress size={24} /></TableCell>
                </TableRow>
              )}
              {!loading && error && (
                <TableRow>
                  <TableCell colSpan={5}><Alert severity="error">{error}</Alert></TableCell>
                </TableRow>
              )}
              {!loading && !error && items.length === 0 && (
                <TableRow>
                  <TableCell colSpan={5} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                    还没有可导出的证据：先发起扫描产出报告，或在「SBOM 中心」登记 SBOM。
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && items.map((item) => (
                <TableRow key={item.projectId} hover>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>{item.projectName || `项目 ${item.projectId}`}</Typography>
                  </TableCell>
                  <TableCell align="center">
                    <Chip label={item.reportCount || 0} size="small" variant="outlined" sx={{ fontSize: 11 }} />
                  </TableCell>
                  <TableCell align="center">
                    <Chip label={item.sbomCount || 0} size="small" variant="outlined" sx={{ fontSize: 11 }} />
                  </TableCell>
                  <TableCell><Typography variant="caption">{formatDateTime(item.latestAt)}</Typography></TableCell>
                  <TableCell align="center">
                    <Button
                      size="small"
                      variant="outlined"
                      aria-label={`evidence-export-row-${item.projectId}`}
                      disabled={exporting}
                      onClick={() => exportEvidence(item.projectId, item.projectName)}
                      sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                    >
                      导出证据包
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      <Dialog open={exportOpen} onClose={() => !exporting && setExportOpen(false)} maxWidth="xs" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>导出证据包</DialogTitle>
        <DialogContent>
          <TextField
            fullWidth select size="small" label="选择项目" sx={{ mt: 1 }}
            value={targetProject}
            onChange={(e) => setTargetProject(e.target.value)}
            helperText="只有已产出报告或 SBOM 的项目可以导出"
          >
            {items.map((item) => (
              <MenuItem key={item.projectId} value={String(item.projectId)}>
                {item.projectName || `项目 ${item.projectId}`}（报告 {item.reportCount || 0} / SBOM {item.sbomCount || 0}）
              </MenuItem>
            ))}
          </TextField>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setExportOpen(false)} disabled={exporting} sx={{ textTransform: 'none' }}>取消</Button>
          <Button
            variant="contained"
            aria-label="evidence-export-submit"
            disabled={exporting || !targetProject}
            onClick={() => {
              const item = items.find((row) => String(row.projectId) === String(targetProject))
              exportEvidence(targetProject, item ? item.projectName : '')
            }}
            sx={{ textTransform: 'none', borderRadius: 2 }}
          >
            {exporting ? '导出中…' : '导出'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}
