import React, { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { checkBackendStatus } from '../api/client'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Typography from '@mui/material/Typography'
import Box from '@mui/material/Box'
import LinearProgress from '@mui/material/LinearProgress'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import SecurityIcon from '@mui/icons-material/Security'
import HistoryIcon from '@mui/icons-material/History'
import RuleIcon from '@mui/icons-material/Rule'
import DnsIcon from '@mui/icons-material/Dns'
import ArrowForwardIcon from '@mui/icons-material/ArrowForward'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'
import CheckCircleIcon from '@mui/icons-material/CheckCircle'
import ErrorIcon from '@mui/icons-material/Error'
import { severityLabel, severityColor } from '../utils'

const kpiData = [
  { label: '项目总数', value: '12', color: '#2563eb', icon: <SecurityIcon /> },
  { label: '今日扫描', value: '8', color: '#22c55e', icon: <HistoryIcon /> },
  { label: '极危风险', value: '3', color: '#dc2626', icon: <WarningAmberIcon /> },
  { label: '平均评分', value: '66.3', color: '#f97316', icon: <CheckCircleIcon /> },
]

const riskDistribution = [
  { label: '极危', value: 15, color: '#dc2626' },
  { label: '高危', value: 25, color: '#f97316' },
  { label: '中危', value: 35, color: '#eab308' },
  { label: '低危', value: 25, color: '#22c55e' },
]

const recentScans = [
  { name: 'spring-boot-app', time: '2026-06-13 14:30', score: 72, level: 'medium' },
  { name: 'react-frontend', time: '2026-06-13 13:20', score: 85, level: 'low' },
  { name: 'node-api-service', time: '2026-06-13 11:45', score: 45, level: 'critical' },
]

const allProjects = [
  { name: 'spring-boot-app', lastScan: '2026-06-13 14:30', components: 156, findings: 12, score: 72, level: 'medium' },
  { name: 'react-frontend', lastScan: '2026-06-13 13:20', components: 89, findings: 3, score: 85, level: 'low' },
  { name: 'node-api-service', lastScan: '2026-06-13 11:45', components: 234, findings: 28, score: 45, level: 'critical' },
  { name: 'python-ml-pipeline', lastScan: '2026-06-12 16:10', components: 67, findings: 5, score: 78, level: 'medium' },
  { name: 'go-micro-service', lastScan: '2026-06-12 10:00', components: 45, findings: 1, score: 95, level: 'safe' },
]

const quickActions = [
  { label: '新建扫描', path: '/scan', color: '#2563eb', icon: <SecurityIcon /> },
  { label: '批量扫描', path: '/scan/batch', color: '#7c3aed', icon: <DnsIcon /> },
  { label: '检测规则', path: '/rules', color: '#059669', icon: <RuleIcon /> },
  { label: '扫描历史', path: '/history', color: '#d97706', icon: <HistoryIcon /> },
]

export default function Dashboard() {
  const navigate = useNavigate()
  const [backendOnline, setBackendOnline] = useState(null) // null = checking

  useEffect(() => {
    checkBackendStatus().then(status => {
      setBackendOnline(status.online)
    }).catch(() => {
      setBackendOnline(false)
    })
  }, [])

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <Typography variant="h5" sx={{ fontWeight: 600 }}>
            总览控制台
          </Typography>
          <Chip
            label={backendOnline === null ? '检测中...' : backendOnline ? '后端已连接' : '后端未连接'}
            size="small"
            icon={backendOnline ? <CheckCircleIcon /> : backendOnline === false ? <ErrorIcon /> : null}
            sx={{
              fontSize: 11,
              bgcolor: backendOnline === null ? '#f1f5f9' : backendOnline ? '#f0fdf4' : '#fef2f2',
              color: backendOnline === null ? '#64748b' : backendOnline ? '#16a34a' : '#dc2626',
            }}
          />
        </Box>
        <Typography variant="body2" sx={{ color: 'text.secondary' }}>
          v3.0.0 | 供应链安全评估引擎
        </Typography>
      </Box>

      {/* KPI Cards */}
      <Grid container spacing={2} sx={{ mb: 3 }}>
        {kpiData.map((kpi, i) => (
          <Grid item xs={6} md={3} key={i}>
            <Card
              sx={{
                borderRadius: 2,
                cursor: 'pointer',
                transition: 'all 0.2s',
                '&:hover': { transform: 'translateY(-2px)', boxShadow: 3 },
              }}
              onClick={() => kpi.label === '极危风险' ? navigate('/history') : null}
            >
              <CardContent sx={{ textAlign: 'center', py: 3 }}>
                <Box sx={{ color: kpi.color, mb: 1, '& .MuiSvgIcon-root': { fontSize: 28 } }}>
                  {kpi.icon}
                </Box>
                <Typography variant="body2" sx={{ color: 'text.secondary', mb: 0.5 }}>
                  {kpi.label}
                </Typography>
                <Typography variant="h4" sx={{ fontWeight: 700, color: kpi.color }}>
                  {kpi.value}
                </Typography>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>

      <Grid container spacing={2} sx={{ mb: 3 }}>
        {/* Quick Actions */}
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2, height: '100%' }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 2 }}>
                快捷操作
              </Typography>
              <Grid container spacing={1}>
                {quickActions.map((action) => (
                  <Grid item xs={6} key={action.label}>
                    <Button
                      fullWidth
                      variant="outlined"
                      startIcon={action.icon}
                      onClick={() => navigate(action.path)}
                      sx={{
                        textTransform: 'none',
                        justifyContent: 'flex-start',
                        borderColor: `${action.color}30`,
                        color: action.color,
                        '&:hover': { borderColor: action.color, bgcolor: `${action.color}08` },
                        py: 1.5,
                      }}
                    >
                      {action.label}
                    </Button>
                  </Grid>
                ))}
              </Grid>
            </CardContent>
          </Card>
        </Grid>

        {/* Risk Distribution */}
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2, height: '100%' }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 2 }}>
                风险等级分布
              </Typography>
              {riskDistribution.map((item, i) => (
                <Box key={i} sx={{ mb: 1.5 }}>
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                    <Typography variant="body2">{item.label}</Typography>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>{item.value}%</Typography>
                  </Box>
                  <LinearProgress
                    variant="determinate"
                    value={item.value}
                    sx={{
                      height: 8,
                      borderRadius: 4,
                      bgcolor: '#e0e0e0',
                      '& .MuiLinearProgress-bar': { bgcolor: item.color, borderRadius: 4 },
                    }}
                  />
                </Box>
              ))}
            </CardContent>
          </Card>
        </Grid>

        {/* Recent Scans */}
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2, height: '100%' }}>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
                <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
                  最近扫描
                </Typography>
                <Button size="small" onClick={() => navigate('/history')} endIcon={<ArrowForwardIcon />} sx={{ textTransform: 'none' }}>
                  查看全部
                </Button>
              </Box>
              {recentScans.map((item, i) => (
                <Box
                  key={i}
                  sx={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    py: 1.5,
                    cursor: 'pointer',
                    borderBottom: i < recentScans.length - 1 ? '1px solid #f0f0f0' : 'none',
                    '&:hover': { bgcolor: '#f8fafc', mx: -1, px: 1, borderRadius: 1 },
                  }}
                  onClick={() => navigate(`/history/${item.name}`)}
                >
                  <Box>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>{item.name}</Typography>
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>{item.time}</Typography>
                  </Box>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                    <Typography variant="body2" sx={{ fontWeight: 500, color: severityColor[item.level] }}>
                      {item.score}
                    </Typography>
                    <Chip
                      label={severityLabel[item.level]}
                      size="small"
                      sx={{ bgcolor: severityColor[item.level], color: '#fff', fontSize: 11, fontWeight: 500 }}
                    />
                  </Box>
                </Box>
              ))}
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* All Projects Table */}
      <Card sx={{ borderRadius: 2 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
            <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
              全部项目
            </Typography>
            <Button size="small" onClick={() => navigate('/history')} endIcon={<ArrowForwardIcon />} sx={{ textTransform: 'none' }}>
              查看全部
            </Button>
          </Box>
          <TableContainer>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell sx={{ fontWeight: 600 }}>项目名称</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>上次扫描</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>组件数</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>发现数</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>评分</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>等级</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {allProjects.map((row, i) => (
                  <TableRow key={i} sx={{ cursor: 'pointer', '&:hover': { bgcolor: '#f8fafc' } }} onClick={() => navigate(`/history/${row.name}`)}>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>{row.name}</Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontSize: 13 }}>{row.lastScan}</Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 500, color: '#2563eb' }}>{row.components}</Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 500, color: row.findings > 0 ? '#dc2626' : '#16a34a' }}>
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
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </CardContent>
      </Card>
    </Box>
  )
}
