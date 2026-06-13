import React, { useState } from 'react'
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
import SearchIcon from '@mui/icons-material/Search'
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
  { name: 'spring-boot-app', time: '2024-01-15 14:30', components: 156, findings: 12, score: 72, level: 'medium' },
  { name: 'react-frontend', time: '2024-01-15 13:20', components: 89, findings: 3, score: 85, level: 'low' },
  { name: 'node-api-service', time: '2024-01-15 11:45', components: 234, findings: 28, score: 45, level: 'critical' },
  { name: 'python-ml-pipeline', time: '2024-01-14 16:10', components: 67, findings: 5, score: 78, level: 'medium' },
  { name: 'go-micro-service', time: '2024-01-14 10:00', components: 45, findings: 1, score: 95, level: 'safe' },
  { name: 'dotnet-web-api', time: '2024-01-13 15:20', components: 112, findings: 9, score: 68, level: 'high' },
  { name: 'vue-admin-panel', time: '2024-01-13 09:15', components: 78, findings: 2, score: 90, level: 'low' },
  { name: 'rust-cli-tool', time: '2024-01-12 17:30', components: 34, findings: 0, score: 100, level: 'safe' },
  { name: 'fastapi-backend', time: '2024-01-12 14:00', components: 95, findings: 15, score: 55, level: 'high' },
  { name: 'flutter-mobile-app', time: '2024-01-11 11:20', components: 145, findings: 22, score: 50, level: 'critical' },
]

export default function History() {
  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('all')

  const filteredRecords = scanRecords.filter(record => {
    const matchSearch = record.name.toLowerCase().includes(search.toLowerCase())
    const matchFilter = filter === 'all' || record.level === filter
    return matchSearch && matchFilter
  })

  return (
    <Box>
      <Typography variant="h5" sx={{ fontWeight: 600, mb: 3 }}>
        扫描历史
      </Typography>

      {/* 搜索栏 */}
      <TextField
        fullWidth
        size="small"
        placeholder="按项目名称搜索"
        value={search}
        onChange={e => setSearch(e.target.value)}
        sx={{ mb: 2, maxWidth: 400 }}
        InputProps={{
          startAdornment: (
            <InputAdornment position="start">
              <SearchIcon sx={{ color: '#9e9e9e' }} />
            </InputAdornment>
          ),
        }}
      />

      {/* 过滤标签 */}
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
            }}
          />
        ))}
      </Box>

      {/* 扫描记录表格 */}
      <Card sx={{ borderRadius: 2 }}>
        <CardContent sx={{ p: 0 }}>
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
                  <TableCell sx={{ fontWeight: 600 }}>操作</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {filteredRecords.map((row, i) => (
                  <TableRow key={i}>
                    <TableCell>{row.name}</TableCell>
                    <TableCell>{row.time}</TableCell>
                    <TableCell>{row.components}</TableCell>
                    <TableCell>{row.findings}</TableCell>
                    <TableCell sx={{ color: severityColor[row.level], fontWeight: 500 }}>{row.score}</TableCell>
                    <TableCell>
                      <Chip
                        label={severityLabel[row.level]}
                        size="small"
                        sx={{
                          bgcolor: severityColor[row.level],
                          color: '#fff',
                          fontSize: 12,
                          fontWeight: 500,
                        }}
                      />
                    </TableCell>
                    <TableCell>
                      <Button size="small" variant="outlined" sx={{ textTransform: 'none', fontSize: 12 }}>
                        查看报告
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
                {filteredRecords.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={7} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                      暂无匹配的扫描记录
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </TableContainer>
        </CardContent>
      </Card>
    </Box>
  )
}
