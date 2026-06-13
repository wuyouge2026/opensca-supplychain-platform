import React from 'react'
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
import Chip from '@mui/material/Chip'
import Button from '@mui/material/Button'
import { severityLabel, severityColor } from '../utils'

const kpiData = [
  { label: '项目总数', value: '12', color: '#2563eb' },
  { label: '今日扫描', value: '8', color: '#22c55e' },
  { label: '极危风险', value: '3', color: '#dc2626' },
  { label: '平均评分', value: '66.3', color: '#f97316' },
]

const riskDistribution = [
  { label: '极危', value: 15, color: '#dc2626' },
  { label: '高危', value: 25, color: '#f97316' },
  { label: '中危', value: 35, color: '#eab308' },
  { label: '低危', value: 25, color: '#22c55e' },
]

const recentScans = [
  { name: 'spring-boot-app', time: '2024-01-15 14:30', score: 72, level: 'medium' },
  { name: 'react-frontend', time: '2024-01-15 13:20', score: 85, level: 'low' },
  { name: 'node-api-service', time: '2024-01-15 11:45', score: 45, level: 'critical' },
]

const allProjects = [
  { name: 'spring-boot-app', lastScan: '2024-01-15 14:30', components: 156, findings: 12, score: 72, level: 'medium' },
  { name: 'react-frontend', lastScan: '2024-01-15 13:20', components: 89, findings: 3, score: 85, level: 'low' },
  { name: 'node-api-service', lastScan: '2024-01-15 11:45', components: 234, findings: 28, score: 45, level: 'critical' },
  { name: 'python-ml-pipeline', lastScan: '2024-01-14 16:10', components: 67, findings: 5, score: 78, level: 'medium' },
  { name: 'go-micro-service', lastScan: '2024-01-14 10:00', components: 45, findings: 1, score: 95, level: 'safe' },
]

export default function Dashboard() {
  return (
    <Box>
      <Typography variant="h5" sx={{ fontWeight: 600, mb: 3 }}>
        总览控制台
      </Typography>

      {/* KPI 卡片 */}
      <Grid container spacing={2} sx={{ mb: 3 }}>
        {kpiData.map((kpi, i) => (
          <Grid item xs={6} md={3} key={i}>
            <Card sx={{ borderRadius: 2 }}>
              <CardContent sx={{ textAlign: 'center', py: 3 }}>
                <Typography variant="body2" sx={{ color: 'text.secondary', mb: 1 }}>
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
        {/* 风险等级分布 */}
        <Grid item xs={12} md={6}>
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

        {/* 最近扫描 */}
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2, height: '100%' }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 2 }}>
                最近扫描
              </Typography>
              {recentScans.map((item, i) => (
                <Box key={i} sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', py: 1, borderBottom: i < recentScans.length - 1 ? '1px solid #f0f0f0' : 'none' }}>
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
                      sx={{
                        bgcolor: severityColor[item.level],
                        color: '#fff',
                        fontSize: 12,
                        fontWeight: 500,
                      }}
                    />
                  </Box>
                </Box>
              ))}
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* 全部项目表格 */}
      <Card sx={{ borderRadius: 2 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
            <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
              全部项目
            </Typography>
            <Button size="small" sx={{ textTransform: 'none', color: '#2563eb' }}>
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
                  <TableRow key={i}>
                    <TableCell>{row.name}</TableCell>
                    <TableCell>{row.lastScan}</TableCell>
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
