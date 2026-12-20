import React, { useState, useEffect, useRef } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import Select from '@mui/material/Select'
import MenuItem from '@mui/material/MenuItem'
import FormControl from '@mui/material/FormControl'
import InputLabel from '@mui/material/InputLabel'
import Alert from '@mui/material/Alert'
import IconButton from '@mui/material/IconButton'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import AddCircleIcon from '@mui/icons-material/AddCircle'
import RemoveCircleIcon from '@mui/icons-material/RemoveCircle'
import SwapHorizIcon from '@mui/icons-material/SwapHoriz'
import ArrowForwardIcon from '@mui/icons-material/ArrowForward'
import GppGoodIcon from '@mui/icons-material/GppGood'
import { fetchSbomProjects, compareSbom } from '../api/client'
import { useActiveCustomer } from '../hooks/useActiveCustomer'

// 对比数据全部来自 GET /api/sbom/compare（审计 P1-4）：
// added/removed 是组件 map（name/version/purl/licenses 数组）；
// changed/license_changed 是 {base, target} 嵌套对，没有 severity；
// summary 只有 added/removed/changed/licenseChanged——组件总数后端没有，不渲染。
function joinLicenses(item) {
  const list = Array.isArray(item?.licenses) ? item.licenses : []
  return list.length ? list.join(', ') : 'UNKNOWN'
}

export default function SBOMCompare() {
  const navigate = useNavigate()
  const { a, b } = useParams()
  // 租户隔离：与 SBOM 中心同口径，列表按激活客户过滤，切换客户即重拉
  const customerId = useActiveCustomer()
  const preselectRef = useRef(true)
  const [sboms, setSboms] = useState([])
  const [baseVersion, setBaseVersion] = useState('')
  const [targetVersion, setTargetVersion] = useState('')
  const [activeTab, setActiveTab] = useState('all')
  const [diff, setDiff] = useState(null)
  const [listError, setListError] = useState(null)
  const [compareError, setCompareError] = useState(null)
  const [loadingList, setLoadingList] = useState(true)

  useEffect(() => {
    let cancelled = false
    setLoadingList(true)
    setListError(null)
    fetchSbomProjects({ customerId })
      .then((data) => {
        if (cancelled) return
        const list = Array.isArray(data) ? data : []
        setSboms(list)
        // 路由参数可选预选：仅首次加载生效，客户切换重拉列表不打断已选
        if (preselectRef.current) {
          preselectRef.current = false
          if (a) setBaseVersion(String(a))
          if (b) setTargetVersion(String(b))
        }
      })
      .catch((err) => { if (!cancelled) setListError(err) })
      .finally(() => { if (!cancelled) setLoadingList(false) })
    return () => { cancelled = true }
    // :a/:b 只在挂载时预选一次，参数变化走重新挂载（路由切换），故不列入依赖
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [customerId])

  useEffect(() => {
    if (!baseVersion || !targetVersion) return
    let cancelled = false
    setCompareError(null)
    setDiff(null)
    compareSbom(baseVersion, targetVersion)
      .then((data) => { if (!cancelled) setDiff(data) })
      .catch((err) => { if (!cancelled) setCompareError(err) })
    return () => { cancelled = true }
  }, [baseVersion, targetVersion])

  const summary = diff?.summary || {}
  const added = diff?.added || []
  const removed = diff?.removed || []
  const changed = diff?.changed || []
  const licenseChanged = diff?.license_changed || []

  const tabs = [
    { key: 'all', label: `全部 (${added.length + removed.length + changed.length + licenseChanged.length})` },
    { key: 'added', label: `新增 (${added.length})`, color: '#52C41A' },
    { key: 'removed', label: `删除 (${removed.length})`, color: '#F5222D' },
    { key: 'changed', label: `版本变化 (${changed.length})`, color: '#FA8C16' },
    { key: 'license', label: `License变化 (${licenseChanged.length})`, color: 'var(--os-accent)' },
  ]

  const sbomOptionLabel = (v) => `${v.project} @ ${v.version}（${v.components} 组件）`

  return (
    <Box>
      {/* Header */}
      <Box sx={{ display: 'flex', alignItems: 'center', mb: 2 }}>
        <IconButton onClick={() => navigate(-1)} sx={{ mr: 1 }}><ArrowBackIcon /></IconButton>
        <Typography variant="h4" sx={{ fontWeight: 600 }}>SBOM 对比</Typography>
      </Box>

      {loadingList && <Typography sx={{ color: 'text.secondary', mb: 2 }}>加载中…</Typography>}
      {listError && <Alert severity="error" sx={{ mb: 2 }}>{listError.message || 'SBOM 列表加载失败'}</Alert>}
      {compareError && <Alert severity="error" sx={{ mb: 2 }}>对比失败：{compareError.message || '请求失败'}</Alert>}

      {/* Version Selector - GitHub Compare style */}
      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent>
          <Grid container spacing={2} alignItems="center">
            <Grid item xs={12} sm={5}>
              <FormControl fullWidth size="small">
                <InputLabel id="sbom-compare-base-label">基准版本 (Base)</InputLabel>
                <Select labelId="sbom-compare-base-label" id="sbom-compare-base" value={baseVersion} label="基准版本 (Base)" onChange={(e) => setBaseVersion(e.target.value)}>
                  {sboms.map((v) => (
                    <MenuItem key={v.id} value={String(v.id)}>{sbomOptionLabel(v)}</MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={12} sm={2} sx={{ textAlign: 'center' }}>
              <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 0.5 }}>
                <Box sx={{ width: 32, height: 2, bgcolor: '#D9D9D9' }} />
                <ArrowForwardIcon sx={{ color: 'var(--os-accent)' }} />
                <Box sx={{ width: 32, height: 2, bgcolor: '#D9D9D9' }} />
              </Box>
            </Grid>
            <Grid item xs={12} sm={5}>
              <FormControl fullWidth size="small">
                <InputLabel id="sbom-compare-target-label">对比版本 (Target)</InputLabel>
                <Select labelId="sbom-compare-target-label" id="sbom-compare-target" value={targetVersion} label="对比版本 (Target)" onChange={(e) => setTargetVersion(e.target.value)}>
                  {sboms.map((v) => (
                    <MenuItem key={v.id} value={String(v.id)}>{sbomOptionLabel(v)}</MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>
          </Grid>
        </CardContent>
      </Card>

      {!baseVersion || !targetVersion ? (
        <Typography variant="body2" sx={{ color: 'text.secondary' }}>请选择基准与目标后对比</Typography>
      ) : !diff && !compareError ? (
        <Typography sx={{ color: 'text.secondary' }}>加载中…</Typography>
      ) : diff && (
        <>
          {/* Summary Cards */}
          <Grid container spacing={2} sx={{ mb: 2.5 }}>
            <Grid item xs={6} sm={3}>
              <Card sx={{ borderRadius: 2, borderLeft: '4px solid #52C41A' }}>
                <CardContent sx={{ py: 2, '&:last-child': { pb: 2 } }}>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>新增组件</Typography>
                  <Typography variant="h4" sx={{ fontWeight: 700, color: '#52C41A', mt: 0.3 }}>+{summary.added ?? 0}</Typography>
                </CardContent>
              </Card>
            </Grid>
            <Grid item xs={6} sm={3}>
              <Card sx={{ borderRadius: 2, borderLeft: '4px solid #F5222D' }}>
                <CardContent sx={{ py: 2, '&:last-child': { pb: 2 } }}>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>删除组件</Typography>
                  <Typography variant="h4" sx={{ fontWeight: 700, color: '#F5222D', mt: 0.3 }}>-{summary.removed ?? 0}</Typography>
                </CardContent>
              </Card>
            </Grid>
            <Grid item xs={6} sm={3}>
              <Card sx={{ borderRadius: 2, borderLeft: '4px solid #FA8C16' }}>
                <CardContent sx={{ py: 2, '&:last-child': { pb: 2 } }}>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>版本变化</Typography>
                  <Typography variant="h4" sx={{ fontWeight: 700, color: '#FA8C16', mt: 0.3 }}>{summary.changed ?? 0}</Typography>
                </CardContent>
              </Card>
            </Grid>
            <Grid item xs={6} sm={3}>
              <Card sx={{ borderRadius: 2, borderLeft: '4px solid var(--os-accent)' }}>
                <CardContent sx={{ py: 2, '&:last-child': { pb: 2 } }}>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>许可变化</Typography>
                  <Typography variant="h4" sx={{ fontWeight: 700, color: 'var(--os-accent)', mt: 0.3 }}>{summary.licenseChanged ?? 0}</Typography>
                </CardContent>
              </Card>
            </Grid>
          </Grid>

          {/* Diff Content - GitHub style */}
          <Card sx={{ borderRadius: 2, overflow: 'hidden' }}>
            {/* Tabs */}
            <Box sx={{ display: 'flex', gap: 0.5, p: 1, borderBottom: '1px solid', borderColor: 'divider', alignItems: 'center' }}>
              {tabs.map((tab) => (
                <Chip
                  key={tab.key}
                  label={tab.label}
                  size="small"
                  onClick={() => setActiveTab(tab.key)}
                  sx={{
                    cursor: 'pointer', fontSize: 12,
                    bgcolor: activeTab === tab.key ? (tab.color || 'var(--os-accent)') : '#F5F5F5',
                    color: activeTab === tab.key ? '#FFF' : '#595959',
                    '&:hover': { opacity: 0.85 },
                  }}
                />
              ))}
            </Box>

            {/* Added Components */}
            {(activeTab === 'all' || activeTab === 'added') && added.map((item, i) => (
              <Box key={`add-${i}`} sx={{ display: 'flex', borderBottom: '1px solid', borderColor: 'divider', '&:last-child': { borderBottom: 'none' } }}>
                <Box sx={{ width: 48, display: 'flex', alignItems: 'center', justifyContent: 'center', bgcolor: '#F6FFED', flexShrink: 0 }}>
                  <AddCircleIcon sx={{ fontSize: 18, color: '#52C41A' }} />
                </Box>
                <Box sx={{ px: 2, py: 1.5, flex: 1 }}>
                  <Typography variant="body2" sx={{ fontWeight: 500 }}>{item.name}@{item.version}</Typography>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>PURL: {item.purl} | License: {joinLicenses(item)}</Typography>
                </Box>
              </Box>
            ))}

            {/* Removed Components */}
            {(activeTab === 'all' || activeTab === 'removed') && removed.map((item, i) => (
              <Box key={`rm-${i}`} sx={{ display: 'flex', borderBottom: '1px solid', borderColor: 'divider' }}>
                <Box sx={{ width: 48, display: 'flex', alignItems: 'center', justifyContent: 'center', bgcolor: '#FFF2F0', flexShrink: 0 }}>
                  <RemoveCircleIcon sx={{ fontSize: 18, color: '#F5222D' }} />
                </Box>
                <Box sx={{ px: 2, py: 1.5, flex: 1 }}>
                  <Typography variant="body2" sx={{ fontWeight: 500, color: '#8C8C8C', textDecoration: 'line-through' }}>
                    {item.name}@{item.version}
                  </Typography>
                  <Typography variant="caption" sx={{ color: '#8C8C8C' }}>PURL: {item.purl} | License: {joinLicenses(item)}</Typography>
                </Box>
              </Box>
            ))}

            {/* Version Changed Components：{base, target} 嵌套对，无 severity */}
            {(activeTab === 'all' || activeTab === 'changed') && changed.map((item, i) => (
              <Box key={`chg-${i}`} sx={{ display: 'flex', borderBottom: '1px solid', borderColor: 'divider' }}>
                <Box sx={{ width: 48, display: 'flex', alignItems: 'center', justifyContent: 'center', bgcolor: '#FFF7E6', flexShrink: 0 }}>
                  <SwapHorizIcon sx={{ fontSize: 18, color: '#FA8C16' }} />
                </Box>
                <Box sx={{ px: 2, py: 1.5, flex: 1, display: 'flex', alignItems: 'center', gap: 2 }}>
                  <Typography variant="body2" sx={{ fontWeight: 500, minWidth: 120 }}>{item.base?.name}</Typography>
                  <Typography variant="body2" sx={{ color: '#F5222D', textDecoration: 'line-through', fontSize: 13 }}>{item.base?.version}</Typography>
                  <ArrowForwardIcon sx={{ fontSize: 16, color: '#8C8C8C' }} />
                  <Typography variant="body2" sx={{ color: '#52C41A', fontWeight: 600, fontSize: 13 }}>{item.target?.version}</Typography>
                </Box>
              </Box>
            ))}

            {/* License Changed：同款嵌套对 */}
            {(activeTab === 'all' || activeTab === 'license') && licenseChanged.map((item, i) => (
              <Box key={`lic-${i}`} sx={{ display: 'flex', borderBottom: '1px solid', borderColor: 'divider' }}>
                <Box sx={{ width: 48, display: 'flex', alignItems: 'center', justifyContent: 'center', bgcolor: 'var(--os-accent-light)', flexShrink: 0 }}>
                  <GppGoodIcon sx={{ fontSize: 18, color: 'var(--os-accent)' }} />
                </Box>
                <Box sx={{ px: 2, py: 1.5, flex: 1, display: 'flex', alignItems: 'center', gap: 2 }}>
                  <Typography variant="body2" sx={{ fontWeight: 500, minWidth: 120 }}>{item.base?.name}</Typography>
                  <Chip label={joinLicenses(item.base)} size="small" sx={{ bgcolor: '#FFF2F0', color: '#F5222D', fontSize: 11, textDecoration: 'line-through' }} />
                  <ArrowForwardIcon sx={{ fontSize: 16, color: '#8C8C8C' }} />
                  <Chip label={joinLicenses(item.target)} size="small" sx={{ bgcolor: '#F6FFED', color: '#52C41A', fontSize: 11, fontWeight: 600 }} />
                </Box>
              </Box>
            ))}

            {activeTab !== 'all' && (
              (activeTab === 'added' && added.length === 0) ||
              (activeTab === 'removed' && removed.length === 0) ||
              (activeTab === 'changed' && changed.length === 0) ||
              (activeTab === 'license' && licenseChanged.length === 0)
            ) && (
              <Box sx={{ textAlign: 'center', py: 4 }}>
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>没有变更项</Typography>
              </Box>
            )}
          </Card>
        </>
      )}
    </Box>
  )
}
