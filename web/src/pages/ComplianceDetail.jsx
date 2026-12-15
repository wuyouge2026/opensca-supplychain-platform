import React, { useEffect, useState } from 'react'
import { useParams, useNavigate, useSearchParams } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemIcon from '@mui/material/ListItemIcon'
import ListItemText from '@mui/material/ListItemText'
import Alert from '@mui/material/Alert'
import LinearProgress from '@mui/material/LinearProgress'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import CheckCircleIcon from '@mui/icons-material/CheckCircle'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'
import {
  fetchComplianceBaselines,
  fetchComplianceControls,
  checkCompliance,
  fetchScanTasks,
} from '../api/client'
import { latestCompletedScanId } from './ComplianceCenter'

const statusColor = { '符合': '#52C41A', '部分符合': '#FA8C16', '不符合': '#F5222D', '未覆盖': '#8c8c8c' }

/**
 * 合规控制项详情页。
 *
 * 控制项定义来自 GET /compliance/controls（按 URL 上的 ?baseline= 取，缺省回落到
 * 第一条基线）；判定结果来自 GET /compliance/check/:scanId（最近一次已完成扫描）。
 * 没有已完成扫描时只展示定义，不伪造状态。
 */
export default function ComplianceDetail() {
  const { controlId } = useParams()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const baselineFromQuery = searchParams.get('baseline') || ''

  const [baseline, setBaseline] = useState('')
  const [controls, setControls] = useState(null)
  const [check, setCheck] = useState(null)
  const [scanId, setScanId] = useState('')
  const [scanLoaded, setScanLoaded] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  // 基线：优先用列表页带过来的 ?baseline=，没有时取基线清单第一条（dengbao_general）
  useEffect(() => {
    if (baselineFromQuery) {
      setBaseline(baselineFromQuery)
      return undefined
    }
    let alive = true
    fetchComplianceBaselines()
      .then((rows) => {
        if (!alive) return
        const list = rows || []
        if (list.length) setBaseline(list[0].id)
        else {
          setError('未获取到合规基线')
          setLoading(false)
        }
      })
      .catch((err) => {
        if (!alive) return
        setError(err.message || '合规基线加载失败')
        setLoading(false)
      })
    return () => { alive = false }
  }, [baselineFromQuery])

  // 最近一次已完成扫描（复用列表页的选取口径；无扫描时不调用合规判定）
  useEffect(() => {
    let alive = true
    fetchScanTasks({ limit: 20 })
      .then((tasks) => { if (alive) setScanId(latestCompletedScanId(tasks)) })
      .catch(() => { if (alive) setScanId('') })
      .finally(() => { if (alive) setScanLoaded(true) })
    return () => { alive = false }
  }, [])

  // 控制项定义随基线加载
  useEffect(() => {
    if (!baseline) return undefined
    let alive = true
    setLoading(true)
    setError('')
    fetchComplianceControls(baseline)
      .then((rows) => { if (alive) setControls(rows || []) })
      .catch((err) => {
        if (!alive) return
        setControls(null)
        setError(err.message || '控制项加载失败')
      })
      .finally(() => { if (alive) setLoading(false) })
    return () => { alive = false }
  }, [baseline])

  // 合规判定必须与控制项列表使用同一基线
  useEffect(() => {
    if (!baseline || !scanId) {
      setCheck(null)
      return undefined
    }
    let alive = true
    checkCompliance(scanId, baseline)
      .then((data) => { if (alive) setCheck(data) })
      .catch((err) => {
        if (!alive) return
        setCheck(null)
        setError(err.message || '合规检查失败')
      })
    return () => { alive = false }
  }, [baseline, scanId])

  const control = controls ? controls.find((c) => c.id === controlId) || null : null
  const checked = check?.controls?.find((c) => c.id === controlId) || null
  const status = checked?.status || control?.status || '未覆盖'
  const matchedRules = control ? checked?.matched_rules ?? control.matched_rules ?? [] : []
  const evaluationItems = control?.evaluation_items || []

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/compliance')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回合规中心</Button>

      {loading && <LinearProgress sx={{ mb: 2 }} />}
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
      {!loading && !error && controls && !control && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          没有这个控制项{controlId ? `：${controlId}` : ''}
        </Alert>
      )}

      {control && (
        <Grid container spacing={2.5}>
          <Grid item xs={12}>
            <Card sx={{ borderRadius: 2 }}>
              <CardContent>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2, gap: 2, flexWrap: 'wrap' }}>
                  <Box>
                    <Typography variant="h5" sx={{ fontWeight: 600 }}>{control.name}</Typography>
                    <Box sx={{ display: 'flex', gap: 1, mt: 0.5, flexWrap: 'wrap' }}>
                      <Chip label={control.id} size="small" sx={{ bgcolor: 'var(--os-accent-light)', color: 'var(--os-accent)', fontSize: 11 }} />
                      <Chip label={control.severity || '中危'} size="small" sx={{ bgcolor: '#fff1f0', color: '#CF1322', fontSize: 11 }} />
                      <Chip
                        label={status}
                        size="small"
                        sx={{
                          bgcolor: `${statusColor[status] || '#8c8c8c'}15`,
                          color: statusColor[status] || '#8c8c8c',
                          fontSize: 11,
                          fontWeight: 500,
                        }}
                      />
                    </Box>
                  </Box>
                  <Button variant="contained" size="small" aria-label="compliance-view-remediation" onClick={() => navigate('/remediation-drafts')} sx={{ textTransform: 'none', borderRadius: 6 }}>查看整改建议</Button>
                </Box>

                {scanLoaded && !scanId && (
                  <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mb: 1.5 }}>
                    暂无可判定的已完成扫描，仅展示控制项定义
                  </Typography>
                )}
                {control.description && (
                  <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2 }}>{control.description}</Typography>
                )}

                <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>评估项</Typography>
                {evaluationItems.length > 0 ? (
                  <List dense>
                    {evaluationItems.map((item, i) => (
                      <ListItem key={i} sx={{ py: 0.3 }}>
                        <ListItemIcon sx={{ minWidth: 28 }}><WarningAmberIcon sx={{ fontSize: 16, color: '#FA8C16' }} /></ListItemIcon>
                        <ListItemText primary={item} primaryTypographyProps={{ fontSize: 13 }} />
                      </ListItem>
                    ))}
                  </List>
                ) : (
                  <Typography variant="body2" sx={{ color: 'text.secondary', mb: 1 }}>暂无评估项</Typography>
                )}

                <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1, mt: 2 }}>匹配规则</Typography>
                {matchedRules.length > 0 ? (
                  <List dense>
                    {matchedRules.map((rule, i) => (
                      <ListItem key={i} sx={{ py: 0.3 }}>
                        <ListItemIcon sx={{ minWidth: 28 }}><CheckCircleIcon sx={{ fontSize: 16, color: '#F5222D' }} /></ListItemIcon>
                        <ListItemText primary={rule} primaryTypographyProps={{ fontSize: 13 }} />
                      </ListItem>
                    ))}
                  </List>
                ) : (
                  <Typography variant="body2" sx={{ color: 'text.secondary' }}>暂无匹配规则</Typography>
                )}
              </CardContent>
            </Card>
          </Grid>
        </Grid>
      )}
    </Box>
  )
}
