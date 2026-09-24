import React, { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import Select from '@mui/material/Select'
import MenuItem from '@mui/material/MenuItem'
import FormControl from '@mui/material/FormControl'
import InputLabel from '@mui/material/InputLabel'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import IconButton from '@mui/material/IconButton'
import Tooltip from '@mui/material/Tooltip'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import AddCircleIcon from '@mui/icons-material/AddCircle'
import RemoveCircleIcon from '@mui/icons-material/RemoveCircle'
import SwapHorizIcon from '@mui/icons-material/SwapHoriz'
import ArrowForwardIcon from '@mui/icons-material/ArrowForward'
import GppGoodIcon from '@mui/icons-material/GppGood'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'

// Mock SBOM diff data
const mockDiff = {
  summary: { added: 3, removed: 2, versionChanged: 4, licenseChanged: 1, totalBefore: 156, totalAfter: 157 },
  added: [
    { name: 'dayjs', version: '1.11.9', purl: 'pkg:npm/dayjs@1.11.9', license: 'MIT' },
    { name: 'zod', version: '3.22.4', purl: 'pkg:npm/zod@3.22.4', license: 'MIT' },
    { name: 'tailwind-merge', version: '2.2.0', purl: 'pkg:npm/tailwind-merge@2.2.0', license: 'MIT' },
  ],
  removed: [
    { name: 'moment', version: '2.29.4', purl: 'pkg:npm/moment@2.29.4', license: 'MIT', reason: '已被 dayjs 替代' },
    { name: 'request', version: '2.88.2', purl: 'pkg:npm/request@2.88.2', license: 'Apache-2.0', reason: '已弃用，不再维护' },
  ],
  versionChanged: [
    { name: 'lodash', from: '4.17.20', to: '4.17.21', severity: 'patch' },
    { name: 'axios', from: '0.21.1', to: '1.6.2', severity: 'major' },
    { name: 'express', from: '4.17.1', to: '4.18.2', severity: 'minor' },
    { name: 'typescript', from: '4.9.5', to: '5.3.3', severity: 'major' },
  ],
  licenseChanged: [
    { name: 'some-package', from: 'GPL-3.0', to: 'MIT', severity: 'improved' },
  ],
}

const mockSbomVersions = [
  { id: 'sbom-v1', project: 'spring-boot-app', version: 'v1.2.0', generated: '2026-06-13 14:30', components: 156 },
  { id: 'sbom-v2', project: 'spring-boot-app', version: 'v1.2.1', generated: '2026-06-14 09:00', components: 157 },
  { id: 'sbom-v3', project: 'spring-boot-app', version: 'v2.0.0', generated: '2026-07-01 10:00', components: 168 },
]

export default function SBOMCompare() {
  const navigate = useNavigate()
  const [baseVersion, setBaseVersion] = useState('sbom-v1')
  const [targetVersion, setTargetVersion] = useState('sbom-v2')
  const [activeTab, setActiveTab] = useState('all')

  const { summary, added, removed, versionChanged, licenseChanged } = mockDiff

  const tabs = [
    { key: 'all', label: `全部 (${added.length + removed.length + versionChanged.length + licenseChanged.length})` },
    { key: 'added', label: `新增 (${added.length})`, color: '#339900' },
    { key: 'removed', label: `删除 (${removed.length})`, color: '#FF3333' },
    { key: 'changed', label: `版本变化 (${versionChanged.length})`, color: '#FF8000' },
    { key: 'license', label: `License变化 (${licenseChanged.length})`, color: '#2D6BE6' },
  ]

  const severityInfo = { patch: { label: '补丁', color: '#339900', bg: 'rgba(51, 153, 0, 0.10)' }, minor: { label: '次要', color: '#2D6BE6', bg: 'rgba(45, 107, 230, 0.10)' }, major: { label: '主要', color: '#FF8000', bg: 'rgba(255, 128, 0, 0.10)' } }

  return (
    <Box>
      {/* Header */}
      <Box sx={{ display: 'flex', alignItems: 'center', mb: 2 }}>
        <IconButton onClick={() => navigate(-1)} sx={{ mr: 1 }}><ArrowBackIcon /></IconButton>
        <Typography variant="h4" sx={{ fontWeight: 600 }}>SBOM 对比</Typography>
      </Box>

      {/* Version Selector - GitHub Compare style */}
      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent>
          <Grid container spacing={2} alignItems="center">
            <Grid item xs={12} sm={5}>
              <FormControl fullWidth size="small">
                <InputLabel>基准版本 (Base)</InputLabel>
                <Select value={baseVersion} label="基准版本 (Base)" onChange={(e) => setBaseVersion(e.target.value)}>
                  {mockSbomVersions.map((v) => (
                    <MenuItem key={v.id} value={v.id}>{v.project} @ {v.version} ({v.components} 组件)</MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={12} sm={2} sx={{ textAlign: 'center' }}>
              <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 0.5 }}>
                <Box sx={{ width: 32, height: 2, bgcolor: '#E6E6E6' }} />
                <ArrowForwardIcon sx={{ color: '#2D6BE6' }} />
                <Box sx={{ width: 32, height: 2, bgcolor: '#E6E6E6' }} />
              </Box>
            </Grid>
            <Grid item xs={12} sm={5}>
              <FormControl fullWidth size="small">
                <InputLabel>对比版本 (Target)</InputLabel>
                <Select value={targetVersion} label="对比版本 (Target)" onChange={(e) => setTargetVersion(e.target.value)}>
                  {mockSbomVersions.map((v) => (
                    <MenuItem key={v.id} value={v.id}>{v.project} @ {v.version} ({v.components} 组件)</MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>
          </Grid>
        </CardContent>
      </Card>

      {/* Summary Cards */}
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={6} sm={3}>
          <Card sx={{ borderRadius: 2, borderLeft: '4px solid #339900' }}>
            <CardContent sx={{ py: 2, '&:last-child': { pb: 2 } }}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>新增组件</Typography>
              <Typography variant="h4" sx={{ fontWeight: 700, color: '#339900', mt: 0.3 }}>+{summary.added}</Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={6} sm={3}>
          <Card sx={{ borderRadius: 2, borderLeft: '4px solid #FF3333' }}>
            <CardContent sx={{ py: 2, '&:last-child': { pb: 2 } }}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>删除组件</Typography>
              <Typography variant="h4" sx={{ fontWeight: 700, color: '#FF3333', mt: 0.3 }}>-{summary.removed}</Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={6} sm={3}>
          <Card sx={{ borderRadius: 2, borderLeft: '4px solid #FF8000' }}>
            <CardContent sx={{ py: 2, '&:last-child': { pb: 2 } }}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>版本变化</Typography>
              <Typography variant="h4" sx={{ fontWeight: 700, color: '#FF8000', mt: 0.3 }}>{summary.versionChanged}</Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={6} sm={3}>
          <Card sx={{ borderRadius: 2, borderLeft: '4px solid #2D6BE6' }}>
            <CardContent sx={{ py: 2, '&:last-child': { pb: 2 } }}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>许可变化</Typography>
              <Typography variant="h4" sx={{ fontWeight: 700, color: '#2D6BE6', mt: 0.3 }}>{summary.licenseChanged}</Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Diff Overview bar */}
      <Box sx={{ display: 'flex', gap: 0.5, mb: 2.5, alignItems: 'center' }}>
        <Typography variant="body2" sx={{ color: 'text.secondary', mr: 1 }}>组件总数:</Typography>
        <Chip label={`${summary.totalBefore} → ${summary.totalAfter}`} size="small" sx={{ bgcolor: '#F2F2F2', fontSize: 12 }} />
        <Box sx={{ flexGrow: 1 }} />
        {tabs.map((tab) => (
          <Chip
            key={tab.key}
            label={tab.label}
            size="small"
            onClick={() => setActiveTab(tab.key)}
            sx={{
              cursor: 'pointer', fontSize: 12,
              bgcolor: activeTab === tab.key ? (tab.color || '#2D6BE6') : '#F2F2F2',
              color: activeTab === tab.key ? '#FFF' : '#999999',
              '&:hover': { opacity: 0.85 },
            }}
          />
        ))}
      </Box>

      {/* Diff Content - GitHub style */}
      <Card sx={{ borderRadius: 2, overflow: 'hidden' }}>
        {/* Added Components */}
        {(activeTab === 'all' || activeTab === 'added') && added.map((item, i) => (
          <Box key={`add-${i}`} sx={{ display: 'flex', borderBottom: '1px solid', borderColor: 'divider', '&:last-child': { borderBottom: 'none' } }}>
            <Box sx={{ width: 48, display: 'flex', alignItems: 'center', justifyContent: 'center', bgcolor: 'rgba(51, 153, 0, 0.10)', flexShrink: 0 }}>
              <AddCircleIcon sx={{ fontSize: 18, color: '#339900' }} />
            </Box>
            <Box sx={{ px: 2, py: 1.5, flex: 1 }}>
              <Typography variant="body2" sx={{ fontWeight: 500 }}>{item.name}@{item.version}</Typography>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>PURL: {item.purl} | License: {item.license}</Typography>
            </Box>
          </Box>
        ))}

        {/* Removed Components */}
        {(activeTab === 'all' || activeTab === 'removed') && removed.map((item, i) => (
          <Box key={`rm-${i}`} sx={{ display: 'flex', borderBottom: '1px solid', borderColor: 'divider' }}>
            <Box sx={{ width: 48, display: 'flex', alignItems: 'center', justifyContent: 'center', bgcolor: 'rgba(255, 51, 51, 0.10)', flexShrink: 0 }}>
              <RemoveCircleIcon sx={{ fontSize: 18, color: '#FF3333' }} />
            </Box>
            <Box sx={{ px: 2, py: 1.5, flex: 1 }}>
              <Typography variant="body2" sx={{ fontWeight: 500, color: '#999999', textDecoration: 'line-through' }}>
                {item.name}@{item.version}
              </Typography>
              <Typography variant="caption" sx={{ color: '#999999' }}>{item.reason}</Typography>
            </Box>
          </Box>
        ))}

        {/* Version Changed Components */}
        {(activeTab === 'all' || activeTab === 'changed') && versionChanged.map((item, i) => {
          const info = severityInfo[item.severity] || {}
          return (
            <Box key={`chg-${i}`} sx={{ display: 'flex', borderBottom: '1px solid', borderColor: 'divider' }}>
              <Box sx={{ width: 48, display: 'flex', alignItems: 'center', justifyContent: 'center', bgcolor: 'rgba(255, 128, 0, 0.10)', flexShrink: 0 }}>
                <SwapHorizIcon sx={{ fontSize: 18, color: '#FF8000' }} />
              </Box>
              <Box sx={{ px: 2, py: 1.5, flex: 1, display: 'flex', alignItems: 'center', gap: 2 }}>
                <Typography variant="body2" sx={{ fontWeight: 500, minWidth: 120 }}>{item.name}</Typography>
                <Typography variant="body2" sx={{ color: '#FF3333', textDecoration: 'line-through', fontSize: 13 }}>{item.from}</Typography>
                <ArrowForwardIcon sx={{ fontSize: 16, color: '#999999' }} />
                <Typography variant="body2" sx={{ color: '#339900', fontWeight: 600, fontSize: 13 }}>{item.to}</Typography>
                <Chip label={info.label} size="small" sx={{ bgcolor: info.bg, color: info.color, fontSize: 10, height: 20 }} />
              </Box>
            </Box>
          )
        })}

        {/* License Changed */}
        {(activeTab === 'all' || activeTab === 'license') && licenseChanged.map((item, i) => (
          <Box key={`lic-${i}`} sx={{ display: 'flex', borderBottom: '1px solid', borderColor: 'divider' }}>
            <Box sx={{ width: 48, display: 'flex', alignItems: 'center', justifyContent: 'center', bgcolor: 'rgba(45, 107, 230, 0.10)', flexShrink: 0 }}>
              <GppGoodIcon sx={{ fontSize: 18, color: '#2D6BE6' }} />
            </Box>
            <Box sx={{ px: 2, py: 1.5, flex: 1, display: 'flex', alignItems: 'center', gap: 2 }}>
              <Typography variant="body2" sx={{ fontWeight: 500, minWidth: 120 }}>{item.name}</Typography>
              <Chip label={item.from} size="small" sx={{ bgcolor: 'rgba(255, 51, 51, 0.10)', color: '#FF3333', fontSize: 11, textDecoration: 'line-through' }} />
              <ArrowForwardIcon sx={{ fontSize: 16, color: '#999999' }} />
              <Chip label={item.to} size="small" sx={{ bgcolor: 'rgba(51, 153, 0, 0.10)', color: '#339900', fontSize: 11, fontWeight: 600 }} />
              <Chip label="许可证改善" size="small" sx={{ bgcolor: 'rgba(45, 107, 230, 0.10)', color: '#2D6BE6', fontSize: 10, height: 20 }} />
            </Box>
          </Box>
        ))}

        {activeTab !== 'all' && (
          (activeTab === 'added' && added.length === 0) ||
          (activeTab === 'removed' && removed.length === 0) ||
          (activeTab === 'changed' && versionChanged.length === 0) ||
          (activeTab === 'license' && licenseChanged.length === 0)
        ) && (
          <Box sx={{ textAlign: 'center', py: 4 }}>
            <Typography variant="body2" sx={{ color: 'text.secondary' }}>没有变更项</Typography>
          </Box>
        )}
      </Card>
    </Box>
  )
}
