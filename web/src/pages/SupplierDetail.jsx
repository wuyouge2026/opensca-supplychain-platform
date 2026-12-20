import React, { useState, useEffect } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import Avatar from '@mui/material/Avatar'
import Alert from '@mui/material/Alert'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import BlockIcon from '@mui/icons-material/Block'
import { fetchSupplierDetail } from '../api/client'
import { RISK_COLORS, severityLabel } from '../utils'

// 评级徽标口径：后端 SupplierDto 只有 level（risk level），没有 mock 时代的 rating。
// 词表对齐全站 severityLabel（utils.js）；DTO 没有的字段（website/scoreHistory）不渲染——
// 宁可少渲染也不编造（审计 P1-3）。
// status 口径与供应商中心列表一致：仅 blacklisted 显示黑名单（大小写不敏感）。

export default function SupplierDetail() {
  const { supplierId } = useParams()
  const navigate = useNavigate()
  const [supplier, setSupplier] = useState(null)
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError(null)
    setSupplier(null)
    fetchSupplierDetail(supplierId)
      .then((data) => { if (!cancelled) setSupplier(data) })
      .catch((err) => { if (!cancelled) setError(err) })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [supplierId])

  if (loading) return <Typography sx={{ color: 'text.secondary' }}>加载中…</Typography>

  if (error) {
    return (
      <Box>
        <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/suppliers')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回供应商列表</Button>
        <Alert severity="error">
          {error.status === 404 ? '供应商不存在或已被删除' : (error.message || '供应商信息加载失败')}
        </Alert>
      </Box>
    )
  }

  const s = supplier
  const rc = RISK_COLORS[s?.level] || {}
  const levelLabel = severityLabel[s?.level] || s?.level || '未知'
  const isBlacklisted = String(s?.status || '').toLowerCase() === 'blacklisted'

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/suppliers')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回供应商列表</Button>
      <Grid container spacing={2.5}>
        <Grid item xs={12} md={8}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, mb: 2 }}>
                <Avatar sx={{ width: 48, height: 48, bgcolor: 'var(--os-accent)', fontSize: 20 }}>{(s?.name || '?').charAt(0)}</Avatar>
                <Box sx={{ flexGrow: 1 }}>
                  <Typography variant="h5" sx={{ fontWeight: 600 }}>{s?.name}</Typography>
                  <Box sx={{ display: 'flex', gap: 1, mt: 0.5 }}>
                    <Chip label={`评级 ${levelLabel}`} size="small" sx={{ bgcolor: '#f6ffed', color: '#52C41A', fontSize: 11 }} />
                    <Chip label={isBlacklisted ? '黑名单' : '正常'} size="small"
                      icon={isBlacklisted ? <BlockIcon sx={{ fontSize: 12 }} /> : undefined}
                      sx={{ bgcolor: isBlacklisted ? '#fff1f0' : '#f6ffed', color: isBlacklisted ? '#F5222D' : '#52C41A', fontSize: 11 }} />
                  </Box>
                </Box>
                <Box sx={{ textAlign: 'right' }}>
                  <Typography variant="h3" sx={{ fontWeight: 700, color: rc.text }}>{s?.score}</Typography>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>安全评分</Typography>
                </Box>
              </Box>
              <Grid container spacing={2}>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>组件数量</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{s?.packages}</Typography></Grid>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>风险数</Typography><Typography variant="body2" sx={{ fontWeight: 500, color: s?.risks > 5 ? '#F5222D' : 'inherit' }}>{s?.risks}</Typography></Grid>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>联系方式</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{s?.contact}</Typography></Grid>
                {s?.code && <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>供应商编号</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{s.code}</Typography></Grid>}
              </Grid>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}
