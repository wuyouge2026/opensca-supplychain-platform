import React, { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom';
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
import Grid from '@mui/material/Grid'
import LinearProgress from '@mui/material/LinearProgress'
import FormControl from '@mui/material/FormControl'
import InputLabel from '@mui/material/InputLabel'
import MenuItem from '@mui/material/MenuItem'
import Select from '@mui/material/Select'
import Alert from '@mui/material/Alert'
import VerifiedIcon from '@mui/icons-material/Verified'
import GppBadIcon from '@mui/icons-material/GppBad'
import HelpOutlineIcon from '@mui/icons-material/HelpOutline'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'
import {
  fetchComplianceBaselines,
  fetchComplianceControls,
  checkCompliance,
  fetchScanTasks,
} from '../api/client'

const statusIcon = { '符合': <VerifiedIcon />, '部分符合': <WarningAmberIcon />, '不符合': <GppBadIcon />, '未覆盖': <HelpOutlineIcon /> }
const statusColor = { '符合': '#52C41A', '部分符合': '#FA8C16', '不符合': '#F5222D', '未覆盖': '#8c8c8c' }
const severityBg = { '严重': '#fff1f0', '高危': '#fff1f0', '中危': '#fff7e6', '低危': '#f6ffed' }

/** 从扫描任务列表里挑最近一个已完成任务：合规判定需要扫描结果，无扫描时只展示控制项定义。 */
export function latestCompletedScanId(tasks) {
  const completed = (tasks || []).filter((t) => t && t.status === 'COMPLETED' && t.id != null)
  if (!completed.length) return ''
  return completed.reduce((best, t) => (Number(t.id) > Number(best.id) ? t : best)).id
}

export default function ComplianceCenter() {
  const navigate = useNavigate()
  const [baselines, setBaselines] = useState([])
  const [baseline, setBaseline] = useState('')
  const [controls, setControls] = useState([])
  const [check, setCheck] = useState(null)
  const [scanId, setScanId] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const selectedBaseline = useMemo(
    () => baselines.find((b) => b.id === baseline) || null,
    [baselines, baseline],
  )

  // 基线清单只在挂载时拉一次；默认选中第一条（后端返回顺序即 dbll_v2 → financial_2024 → basic）
  useEffect(() => {
    let alive = true
    fetchComplianceBaselines()
      .then((rows) => {
        if (!alive) return
        const list = rows || []
        setBaselines(list)
        if (list.length) setBaseline((prev) => prev || list[0].id)
        else setLoading(false)
      })
      .catch((err) => {
        if (!alive) return
        setError(err.message || '合规基线加载失败')
        setLoading(false)
      })
    return () => { alive = false }
  }, [])

  // 最近一次已完成扫描：用于把基线传给 /compliance/check（无扫描时跳过，不伪造状态）
  useEffect(() => {
    let alive = true
    fetchScanTasks({ limit: 20 })
      .then((tasks) => { if (alive) setScanId(latestCompletedScanId(tasks)) })
      .catch(() => { if (alive) setScanId('') })
    return () => { alive = false }
  }, [])

  // 控制项列表随基线切换重载
  useEffect(() => {
    if (!baseline) return undefined
    let alive = true
    setLoading(true)
    setError('')
    fetchComplianceControls(baseline)
      .then((rows) => { if (alive) setControls(rows || []) })
      .catch((err) => { if (alive) setError(err.message || '控制项加载失败') })
      .finally(() => { if (alive) setLoading(false) })
    return () => { alive = false }
  }, [baseline])

  // 合规判定必须用同一个基线（否则列表与判定会指向不同标准）
  useEffect(() => {
    if (!baseline || !scanId) {
      setCheck(null)
      return undefined
    }
    let alive = true
    checkCompliance(scanId, baseline)
      .then((data) => { if (alive) setCheck(data) })
      .catch((err) => { if (alive) setError(err.message || '合规检查失败') })
    return () => { alive = false }
  }, [baseline, scanId])

  const rows = useMemo(() => {
    const checkedById = new Map((check?.controls || []).map((c) => [c.id, c]))
    return controls.map((c) => {
      const checked = checkedById.get(c.id)
      return {
        ...c,
        status: checked?.status || c.status || '未覆盖',
        matched_rules: checked?.matched_rules || c.matched_rules || [],
        severity: c.severity || checked?.severity || '中危',
      }
    })
  }, [controls, check])

  const counts = useMemo(() => ({
    compliant: rows.filter((c) => c.status === '符合').length,
    partial: rows.filter((c) => c.status === '部分符合').length,
    nonCompliant: rows.filter((c) => c.status === '不符合').length,
    total: rows.length,
  }), [rows])
  const passRate = counts.total
    ? Math.round((counts.compliant + counts.partial) / counts.total * 100)
    : 0

  // 切换基线时先清掉旧判定，避免旧基线的状态短暂挂在新列表上
  const handleBaselineChange = useCallback((event) => {
    setCheck(null)
    setBaseline(event.target.value)
  }, [])

  // 进入详情页时带上当前基线，保证详情按同一套标准加载控制项与判定
  const openControl = useCallback((id) => {
    const qs = baseline ? `?baseline=${encodeURIComponent(baseline)}` : ''
    navigate(`/compliance/${encodeURIComponent(id)}${qs}`)
  }, [baseline, navigate])

  return (
    <Box>
      <Typography variant="h4" sx={{ fontWeight: 600, mb: 2.5 }}>合规中心</Typography>

      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'flex-start', gap: 2, py: 2 }}>
          <FormControl size="small" sx={{ minWidth: 220 }}>
            <InputLabel id="compliance-baseline-label">合规基线</InputLabel>
            {baselines.length > 0 && (
              <Select
                labelId="compliance-baseline-label"
                label="合规基线"
                value={baseline}
                onChange={handleBaselineChange}
                inputProps={{ 'data-testid': 'compliance-baseline-select' }}
              >
                {baselines.map((b) => (
                  <MenuItem key={b.id} value={b.id}>{b.name}</MenuItem>
                ))}
              </Select>
            )}
          </FormControl>
          <Box sx={{ flex: 1, minWidth: 260 }}>
            <Typography variant="body2" sx={{ color: 'text.secondary' }} data-testid="baseline-description">
              {selectedBaseline?.description || '正在加载基线信息…'}
            </Typography>
            <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 0.5 }}>
              {check
                ? `已按当前基线判定：${check.project_name || '未命名扫描'}（${check.total_count ?? 0} 项）`
                : '暂无可判定的已完成扫描，下方仅展示控制项定义'}
            </Typography>
          </Box>
          {selectedBaseline && (
            <Chip label={selectedBaseline.id} size="small" sx={{ bgcolor: 'var(--os-accent-light)', color: 'var(--os-accent)', fontSize: 11 }} />
          )}
        </CardContent>
      </Card>

      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
      {loading && <LinearProgress sx={{ mb: 2 }} />}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={3}>
          <Card sx={{ borderRadius: 2, bgcolor: '#f0f5ff', border: '1px solid #d6e4ff' }}>
            <CardContent sx={{ textAlign: 'center', py: 3 }}>
              <Typography variant="h3" sx={{ fontWeight: 700, color: 'var(--os-accent)' }}>{passRate}%</Typography>
              <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.5 }}>合规通过率</Typography>
              <LinearProgress variant="determinate" value={passRate}
                sx={{ mt: 1.5, height: 6, borderRadius: 3, bgcolor: 'var(--os-accent-light)', '& .MuiLinearProgress-bar': { bgcolor: 'var(--os-accent)' } }} />
            </CardContent>
          </Card>
        </Grid>
        {[
          { label: '符合', value: counts.compliant, color: '#52C41A', bg: '#f6ffed' },
          { label: '部分符合', value: counts.partial, color: '#FA8C16', bg: '#fff7e6' },
          { label: '不符合', value: counts.nonCompliant, color: '#F5222D', bg: '#fff1f0' },
        ].map((item, i) => (
          <Grid item xs={4} md={3} key={i}>
            <Card sx={{ borderRadius: 2, border: `1px solid ${item.bg}` }}>
              <CardContent sx={{ textAlign: 'center', py: 2.5 }}>
                <Typography variant="h3" sx={{ fontWeight: 700, color: item.color }}>{item.value}</Typography>
                <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.5 }}>{item.label}</Typography>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>

      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>控制项编号</TableCell>
                <TableCell>控制项名称</TableCell>
                <TableCell>严重程度</TableCell>
                <TableCell>合规状态</TableCell>
                <TableCell align="center">相关规则</TableCell>
                <TableCell align="center">操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map((c) => (
                <TableRow key={c.id} hover sx={{ cursor: 'pointer' }} onClick={() => openControl(c.id)}>
                  <TableCell><Typography variant="body2" sx={{ fontWeight: 500, color: 'var(--os-accent)' }}>{c.id}</Typography></TableCell>
                  <TableCell>{c.name}</TableCell>
                  <TableCell><Chip label={c.severity} size="small" sx={{ bgcolor: severityBg[c.severity] || '#fff1f0', color: '#CF1322', fontSize: 11 }} /></TableCell>
                  <TableCell>
                    <Chip icon={statusIcon[c.status]} label={c.status} size="small"
                      sx={{ bgcolor: `${statusColor[c.status] || '#8c8c8c'}15`, color: statusColor[c.status] || '#8c8c8c', fontSize: 11, fontWeight: 500 }} />
                  </TableCell>
                  <TableCell align="center">
                    <Typography sx={{ fontWeight: 600, color: c.matched_rules.length > 0 ? '#F5222D' : '#52C41A' }}>
                      {c.matched_rules.length}
                    </Typography>
                  </TableCell>
                  <TableCell align="center">
                    <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12, borderRadius: 6 }}
                      onClick={(e) => { e.stopPropagation(); openControl(c.id) }}>
                      详情
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
              {!rows.length && !loading && (
                <TableRow>
                  <TableCell colSpan={6} align="center" sx={{ color: 'text.secondary', py: 4 }}>
                    该基线暂无控制项
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
    </Box>
  )
}
