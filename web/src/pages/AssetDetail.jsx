import React, { useCallback, useEffect, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { RISK_COLORS, STATUS_COLORS, formatDateTime } from '../utils'
import { fetchAssetDetail, fetchFindings } from '../api/client'
import { findingCveId } from './RiskCenter'

/** 资产详情：展示扫描同步过来的真实组件与它关联的风险。
 *
 * 这页原本是写死的 mock（固定 log4j-core + 3 条假漏洞），组件真正入库后会误导使用者，
 * 因此改为读 GET /assets/{id}，并列出该组件的真实 findings（与风险中心同源）。
 *
 * 风险列表按 **asset_id** 取（GET /findings?assetId=，V26）。此前是拉全量风险再按
 * componentName 比字符串：名字写法一变就漏，同一项目里的同名组件也会被算进来。
 * asset_id 为 NULL 的发现（文件/配置/密钥这类非组件级风险）不会出现在任何资产下——
 * 这是有意的语义，不是"漏了"。
 */
export default function AssetDetail() {
  const { assetId } = useParams()
  const navigate = useNavigate()
  const [asset, setAsset] = useState(null)
  const [findings, setFindings] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const detail = await fetchAssetDetail(assetId)
      setAsset(detail)
      // 服务端按 asset_id 过滤（V26），不再把全库风险拉到浏览器里再按名字比对
      const rows = await fetchFindings({ assetId })
      setFindings(rows || [])
      setError('')
    } catch (err) {
      setError(err.message || '资产详情加载失败')
    } finally {
      setLoading(false)
    }
  }, [assetId])

  useEffect(() => { load() }, [load])

  if (loading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}>
        <CircularProgress />
      </Box>
    )
  }

  if (error || !asset) {
    return (
      <Box>
        <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/assets')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>
          返回资产列表
        </Button>
        <Alert severity="error">{error || '资产不存在'}</Alert>
      </Box>
    )
  }

  const score = Number(asset.score) || 0
  const level = score >= 80 ? 'critical' : score >= 60 ? 'high' : score >= 30 ? 'medium' : 'low'
  const rc = RISK_COLORS[level] || {}

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/assets')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>
        返回资产列表
      </Button>
      <Grid container spacing={2.5}>
        <Grid item xs={12} md={8}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
                <Box>
                  <Typography variant="h5" sx={{ fontWeight: 600 }}>{asset.name}</Typography>
                  <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.3 }}>
                    {asset.purl || '无 purl'}
                  </Typography>
                </Box>
                <Chip label={`风险 ${score}`} size="small" sx={{ bgcolor: rc.bg, color: rc.text, fontWeight: 600, fontSize: 13, px: 1 }} />
              </Box>
              <Grid container spacing={2}>
                <Grid item xs={4}>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>版本</Typography>
                  <Typography variant="body2" sx={{ fontWeight: 500 }}>{asset.version || '--'}</Typography>
                </Grid>
                <Grid item xs={4}>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>生态</Typography>
                  <Typography variant="body2" sx={{ fontWeight: 500 }}>{asset.ecosystem || '--'}</Typography>
                </Grid>
                <Grid item xs={4}>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>许可证</Typography>
                  <Typography variant="body2" sx={{ fontWeight: 500 }}>{asset.license || '未声明'}</Typography>
                </Grid>
              </Grid>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2, height: '100%' }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1.5 }}>安全评分</Typography>
              <Box sx={{ textAlign: 'center', py: 1 }}>
                <Typography variant="h2" sx={{ fontWeight: 700, color: rc.text }}>{score}</Typography>
                <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 0.5 }}>
                  漏洞 {asset.vulns ?? 0} 条（严重 {asset.critical ?? 0} 条）
                </Typography>
              </Box>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1.5 }}>
                关联漏洞（{findings.length}）
              </Typography>
              {findings.length === 0 ? (
                <Typography variant="body2" sx={{ color: 'text.secondary', py: 2 }}>
                  该资产暂无关联漏洞。只有组件级风险会关联到资产；文件、配置、密钥类发现不归属任何资产。
                  若刚完成扫描，可稍后刷新。
                </Typography>
              ) : (
                <TableContainer>
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>漏洞编号</TableCell>
                        <TableCell>标题</TableCell>
                        <TableCell>严重程度</TableCell>
                        <TableCell>状态</TableCell>
                        <TableCell>发现时间</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {findings.slice(0, 20).map((item) => {
                        const sev = String(item.severity || '').toLowerCase()
                        const severityMeta = { critical: '极危', high: '高危', medium: '中危', low: '低危', info: '信息' }
                        const severityCn = severityMeta[sev] || item.severity || '--'
                        const colorKey = Object.entries(severityMeta).find(([, cn]) => cn === severityCn)?.[0] || 'low'
                        const sc = STATUS_COLORS[String(item.status || '').toLowerCase()] || {}
                        return (
                          <TableRow
                            key={item.id}
                            hover
                            sx={{ cursor: 'pointer' }}
                            onClick={() => navigate(`/risks/${item.id}`)}
                          >
                            <TableCell>
                              <Typography variant="body2" sx={{ color: 'var(--os-accent)', fontWeight: 500, fontSize: 13 }}>
                                {findingCveId(item)}
                              </Typography>
                            </TableCell>
                            <TableCell>
                              <Typography variant="body2" sx={{ fontSize: 13 }}>{item.title || '--'}</Typography>
                            </TableCell>
                            <TableCell>
                              <Chip label={severityCn} size="small" sx={{ bgcolor: (RISK_COLORS[colorKey] || {}).bg, color: (RISK_COLORS[colorKey] || {}).text, fontSize: 11 }} />
                            </TableCell>
                            <TableCell>
                              <Chip label={sc.label || item.status || '--'} size="small" sx={{ bgcolor: sc.bg, color: sc.text, fontSize: 11 }} />
                            </TableCell>
                            <TableCell><Typography variant="caption">{formatDateTime(item.createdAt)}</Typography></TableCell>
                          </TableRow>
                        )
                      })}
                    </TableBody>
                  </Table>
                </TableContainer>
              )}
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}
