import React, { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import TextField from '@mui/material/TextField'
import Chip from '@mui/material/Chip'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import InputAdornment from '@mui/material/InputAdornment'
import IconButton from '@mui/material/IconButton'
import Tooltip from '@mui/material/Tooltip'
import SearchIcon from '@mui/icons-material/Search'
import VisibilityIcon from '@mui/icons-material/Visibility'
import DeleteIcon from '@mui/icons-material/Delete'
import { severityLabel, severityColor } from '../utils'

const filterOptions = [
  { label: '全部', value: 'all' },
  { label: '极危', value: 'critical' },
  { label: '高危', value: 'high' },
  { label: '中危', value: 'medium' },
  { label: '低危', value: 'low' },
  { label: '安全', value: 'safe' },
]

const scanRecords = [
  { id: 's1', name: 'spring-boot-app', time: '2026-06-13 14:30', components: 156, findings: 12, score: 72, level: 'medium' },
  { id: 's2', name: 'react-frontend', time: '2026-06-13 13:20', components: 89, findings: 3, score: 85, level: 'low' },
  { id: 's3', name: 'node-api-service', time: '2026-06-13 11:45', components: 234, findings: 28, score: 45, level: 'critical' },
  { id: 's4', name: 'python-ml-pipeline', time: '2026-06-12 16:10', components: 67, findings: 5, score: 78, level: 'medium' },
  { id: 's5', name: 'go-micro-service', time: '2026-06-12 10:00', components: 45, findings: 1, score: 95, level: 'safe' },
  { id: 's6', name: 'dotnet-web-api', time: '2026-06-11 15:20', components: 112, findings: 9, score: 68, level: 'high' },
  { id: 's7', name: 'vue-admin-panel', time: '2026-06-11 09:15', components: 78, findings: 2, score: 90, level: 'low' },
  { id: 's8', name: 'rust-cli-tool', time: '2026-06-10 17:30', components: 34, findings: 0, score: 100, level: 'safe' },
  { id: 's9', name: 'fastapi-backend', time: '2026-06-10 14:00', components: 95, findings: 15, score: 55, level: 'high' },
  { id: 's10', name: 'flutter-mobile-app', time: '2026-06-09 11:20', components: 145, findings: 22, score: 50, level: 'critical' },
]

export default function History() {
  const navigate = useNavigate()
  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('all')
  const [records, setRecords] = useState(scanRecords)

  const filteredRecords = records.filter(record => {
    const matchSearch = record.name.toLowerCase().includes(search.toLowerCase())
    const matchFilter = filter === 'all' || record.level === filter
    return matchSearch && matchFilter
  })

  const handleDelete = (id, e) => {
    e.stopPropagation()
    setRecords(prev => prev.filter(r => r.id !== id))
  }

  return (
    <Box>
      <Typography variant="h5" sx={{ fontWeight: 600, mb: 3 }}>
        扫描历史
      </Typography>

      {/* Search Bar & Stats */}
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2, flexWrap: 'wrap', gap: 1 }}>
        <TextField
          size="small"
          placeholder="按项目名称搜索"
          value={search}
          onChange={e => setSearch(e.target.value)}
          sx={{ maxWidth: 360 }}
          InputProps={{
            startAdornment: (
              <InputAdornment position="start">
                <SearchIcon sx={{ color: '#9e9e9e' }} />
              </InputAdornment>
            ),
          }}
        />
        <Typography variant="body2" sx={{ color: 'text.secondary' }}>
          共 {filteredRecords.length} 条记录
        </Typography>
      </Box>

      {/* Filter Chips */}
      <Box sx={{ display: 'flex', gap: 1, mb: 2, flexWrap: 'wrap' }}>
        {filterOptions.map(opt => (
          <Chip
            key={opt.value}
            label={opt.label}
            onClick={() => setFilter(opt.value)}
            variant={filter === opt.value ? 'filled' : 'outlined'}
            sx={{
              fontWeight: 500,
              bgcolor: filter === opt.value ? (opt.value !== 'all' ? severityColor[opt.value] : '#2563eb') : 'transparent',
              color: filter === opt.value ? '#fff' : 'inherit',
              borderColor: opt.value !== 'all' ? severityColor[opt.value] : undefined,
              '&:hover': { opacity: 0.85 },
            }}
          />
        ))}
      </Box>

      {/* Scan Records Table */}
      <Card sx={{ borderRadius: 2 }}>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ fontWeight: 600 }}>项目名称</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>扫描时间</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>组件数</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>发现数</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>评分</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>等级</TableCell>
                <TableCell sx={{ fontWeight: 600, width: 140 }}>操作</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {filteredRecords.map((row) => (
                <TableRow
                  key={row.id}
                  sx={{ cursor: 'pointer', '&:hover': { bgcolor: '#f8fafc' } }}
                  onClick={() => navigate(`/history/${row.id}`)}
                >
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>{row.name}</Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontSize: 13 }}>{row.time}</Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 500, color: '#2563eb' }}>
                      {row.components}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <Typography
                      variant="body2"
                      sx={{
                        fontWeight: 500,
                        color: row.findings > 0 ? '#dc2626' : '#16a34a',
                      }}
                    >
                      {row.findings}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 600, color: severityColor[row.level] }}>
                      {row.score}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <Chip
                      label={severityLabel[row.level]}
                      size="small"
                      sx={{ bgcolor: severityColor[row.level], color: '#fff', fontSize: 11, fontWeight: 500 }}
                    />
                  </TableCell>
                  <TableCell>
                    <Box sx={{ display: 'flex', gap: 0.5 }}>
                      <Tooltip title="查看报告">
                        <IconButton
                          size="small"
                          onClick={(e) => { e.stopPropagation(); navigate(`/history/${row.id}`) }}
                          sx={{ color: '#2563eb' }}
                        >
                          <VisibilityIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                      <Tooltip title="删除记录">
                        <IconButton
                          size="small"
                          onClick={(e) => handleDelete(row.id, e)}
                          sx={{ color: '#94a3b8' }}
                        >
                          <DeleteIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                    </Box>
                  </TableCell>
                </TableRow>
              ))}
              {filteredRecords.length === 0 && (
                <TableRow>
                  <TableCell colSpan={7} align="center" sx={{ py: 6, color: 'text.secondary' }}>
                    <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 1 }}>
                      <SearchIcon sx={{ fontSize: 40, color: '#cbd5e1' }} />
                      <Typography variant="body2">暂无匹配的扫描记录</Typography>
                      <Button
                        size="small"
                        variant="outlined"
                        onClick={() => navigate('/scan')}
                        sx={{ textTransform: 'none' }}
                      >
                        新建扫描
                      </Button>
                    </Box>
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
