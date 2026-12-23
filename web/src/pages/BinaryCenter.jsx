import React, { useEffect, useState, useRef } from 'react';
import { Box, Typography, Card, Button, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Chip, CircularProgress, Alert, LinearProgress, IconButton, Paper } from '@mui/material';
import { CloudUpload as UploadIcon, Description as FileIcon, Delete as DeleteIcon, BugReport as VulnIcon, Inventory as JarIcon } from '@mui/icons-material';
import { api } from '../api/client';
import { severityColor, formatBytes } from '../utils';

export default function BinaryCenter() {
  const [files, setFiles] = useState([])
  const [uploading, setUploading] = useState(false)
  const [analyzing, setAnalyzing] = useState(false)
  const [error, setError] = useState('')
  const [selectedFile, setSelectedFile] = useState(null)
  const fileInputRef = useRef(null)

  // 刷新页面后从服务端恢复历史（V42 binary_asset 持久化）
  useEffect(() => {
    api.get('/binary')
      .then((data) => setFiles(Array.isArray(data) ? data : []))
      .catch(() => {})
  }, [])

  const handleFileSelect = async (e) => {
    const file = e.target.files?.[0]
    if (!file) return

    setUploading(true)
    setError('')
    setAnalyzing(true)

    try {
      const formData = new FormData()
      formData.append('file', file)

      const result = await api.post('/binary/upload', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      })

      const newEntry = {
        id: result.binary_id,
        filename: file.name,
        size: file.size,
        type: result.type,
        uploadedAt: new Date().toISOString(),
        components: result.components_count || 0,
        vulns: result.vuln_count || 0,
        analysis: result.analysis,
        vulnerabilities: result.vulnerabilities || [],
      }

      setFiles((prev) => [newEntry, ...prev])
      setSelectedFile(newEntry.id)
    } catch (err) {
      setError(err.message || '上传或分析失败')
    } finally {
      setUploading(false)
      setAnalyzing(false)
    }
  }

  const handleDelete = async (id) => {
    try {
      await api.delete(`/binary/${encodeURIComponent(id)}`)
      setFiles((prev) => prev.filter((f) => f.id !== id))
      if (selectedFile === id) setSelectedFile(null)
    } catch (err) {
      setError(err.message || '删除二进制分析记录失败')
    }
  }

  const selected = files.find((f) => f.id === selectedFile)

  const getFileTypeIcon = (type) => {
    switch (type) {
      case 'jar': return <JarIcon sx={{ color: '#e91e63' }} />
      case 'war': return <JarIcon sx={{ color: '#ff9800' }} />
      case 'firmware': return <FileIcon sx={{ color: '#4caf50' }} />
      default: return <FileIcon color="action" />
    }
  }

  const getFileTypeLabel = (type) => {
    const labels = { jar: 'JAR', war: 'WAR', firmware: '固件', elf: 'ELF', zip: 'ZIP' }
    return labels[type] || type
  }

  return (
    <Box>
      {/* 页面标题 + 上传按钮 */}
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Typography variant="h5" sx={{ fontWeight: 600 }}>二进制制品分析</Typography>
        <Button
          variant="contained"
          startIcon={<UploadIcon />}
          onClick={() => fileInputRef.current?.click()}
          disabled={uploading}
        >
          {uploading ? '上传中...' : '上传二进制文件'}
        </Button>
        <input
          ref={fileInputRef}
          type="file"
          hidden
          accept=".jar,.war,.ear,.bin,.img,.fw,.so,.elf"
          onChange={handleFileSelect}
        />
      </Box>

      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}

      {analyzing && (
        <Paper sx={{ p: 3, mb: 2, textAlign: 'center' }}>
          <CircularProgress size={32} sx={{ mb: 1 }} />
          <Typography variant="body2" color="text.secondary">正在分析二进制文件，请稍候...</Typography>
          <LinearProgress sx={{ mt: 2 }} />
        </Paper>
      )}

      <Box sx={{ display: 'flex', gap: 2 }}>
        {/* 左侧：文件列表 */}
        <Card sx={{ flex: 1, minWidth: 0 }}>
          <TableContainer>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>文件名</TableCell>
                  <TableCell>类型</TableCell>
                  <TableCell align="right">大小</TableCell>
                  <TableCell align="right">组件</TableCell>
                  <TableCell align="right">漏洞</TableCell>
                  <TableCell align="center">操作</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {files.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                      <UploadIcon sx={{ fontSize: 48, mb: 1, opacity: 0.3 }} />
                      <Typography>暂无分析记录，点击右上角上传二进制文件</Typography>
                    </TableCell>
                  </TableRow>
                ) : (
                  files.map((f) => (
                    <TableRow
                      key={f.id}
                      hover
                      selected={selectedFile === f.id}
                      sx={{ cursor: 'pointer' }}
                      onClick={() => setSelectedFile(f.id)}
                    >
                      <TableCell>
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                          {getFileTypeIcon(f.type)}
                          <Typography variant="body2" noWrap sx={{ maxWidth: 200 }}>
                            {f.filename}
                          </Typography>
                        </Box>
                      </TableCell>
                      <TableCell>
                        <Chip label={getFileTypeLabel(f.type)} size="small" color={f.type === 'jar' ? 'warning' : 'default'} />
                      </TableCell>
                      <TableCell align="right">{formatBytes(f.size)}</TableCell>
                      <TableCell align="right">
                        <Chip label={f.components} size="small" color="primary" variant="outlined" />
                      </TableCell>
                      <TableCell align="right">
                        {f.vulns > 0 ? (
                          <Chip label={f.vulns} size="small" color="error" icon={<VulnIcon />} />
                        ) : (
                          <Typography variant="body2" color="text.secondary">0</Typography>
                        )}
                      </TableCell>
                      <TableCell align="center">
                        <IconButton size="small" onClick={(e) => { e.stopPropagation(); handleDelete(f.id) }}>
                          <DeleteIcon fontSize="small" />
                        </IconButton>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </TableContainer>
        </Card>

        {/* 右侧：详情面板 */}
        {selected && (
          <Card sx={{ width: 400, flexShrink: 0, p: 2, maxHeight: '70vh', overflow: 'auto' }}>
            <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 2 }}>
              {selected.filename}
            </Typography>

            {/* 基本信息 */}
            <Box sx={{ mb: 2 }}>
              <Typography variant="caption" color="text.secondary">基本信息</Typography>
              <Box sx={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 1, mt: 1 }}>
                <Box>
                  <Typography variant="caption" color="text.secondary">类型</Typography>
                  <Typography variant="body2">{getFileTypeLabel(selected.type)}</Typography>
                </Box>
                <Box>
                  <Typography variant="caption" color="text.secondary">大小</Typography>
                  <Typography variant="body2">{formatBytes(selected.size)}</Typography>
                </Box>
                <Box>
                  <Typography variant="caption" color="text.secondary">组件数</Typography>
                  <Typography variant="body2">{selected.components}</Typography>
                </Box>
                <Box>
                  <Typography variant="caption" color="text.secondary">漏洞数</Typography>
                  <Typography variant="body2">{selected.vulns}</Typography>
                </Box>
              </Box>
            </Box>

            {/* 组件列表 */}
            {selected.analysis?.components?.length > 0 && (
              <Box sx={{ mb: 2 }}>
                <Typography variant="caption" color="text.secondary">检测到的组件</Typography>
                <Table size="small" sx={{ mt: 1 }}>
                  <TableHead>
                    <TableRow>
                      <TableCell>组件名</TableCell>
                      <TableCell>版本</TableCell>
                      <TableCell>来源</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {selected.analysis.components.slice(0, 20).map((c, i) => (
                      <TableRow key={i}>
                        <TableCell>
                          <Typography variant="body2" noWrap sx={{ maxWidth: 120 }}>{c.name}</Typography>
                        </TableCell>
                        <TableCell>
                          <Chip label={c.version} size="small" variant="outlined" />
                        </TableCell>
                        <TableCell>
                          <Chip label={c.source || c.match_type || '-'} size="small" variant="outlined" />
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </Box>
            )}

            {/* 漏洞列表 */}
            {selected.vulnerabilities?.length > 0 && (
              <Box>
                <Typography variant="caption" color="text.secondary">检测到的漏洞</Typography>
                {selected.vulnerabilities.slice(0, 10).map((v, i) => (
                  <Box key={i} sx={{ display: 'flex', alignItems: 'center', gap: 1, mt: 1 }}>
                    <Chip
                      label={v.severity}
                      size="small"
                      sx={{ bgcolor: severityColor[v.severity] || '#8C8C8C', color: '#fff', minWidth: 60 }}
                    />
                    <Box sx={{ flex: 1, minWidth: 0 }}>
                      <Typography variant="body2" noWrap>{v.id}</Typography>
                      <Typography variant="caption" color="text.secondary" noWrap>
                        {v.package_name}@{v.package_version}
                      </Typography>
                    </Box>
                  </Box>
                ))}
              </Box>
            )}

            {/* 分析时间 */}
            <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 2 }}>
              上传时间: {new Date(selected.uploadedAt).toLocaleString()}
            </Typography>
          </Card>
        )}
      </Box>
    </Box>
  )
}
