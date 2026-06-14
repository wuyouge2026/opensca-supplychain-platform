import React from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import LinearProgress from '@mui/material/LinearProgress'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemText from '@mui/material/ListItemText'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import RefreshIcon from '@mui/icons-material/Refresh'

const mockScan = {
  id: 'SCAN-001', project: 'spring-boot-app', status: 'completed', progress: 100,
  engine: 'Trivy + Semgrep + DepReach', score: 72, level: 'medium',
  components: 156, findings: 23, createdAt: '2026-06-13T14:30:00', completedAt: '2026-06-13T14:35:00',
  logs: [
    { time: '14:30:00', level: 'info', msg: '扫描任务初始化' },
    { time: '14:30:02', level: 'info', msg: 'Trivy 扫描开始' },
    { time: '14:31:15', level: 'info', msg: 'Trivy 扫描完成，发现 15 个漏洞' },
    { time: '14:31:20', level: 'info', msg: 'Semgrep 扫描开始' },
    { time: '14:32:30', level: 'info', msg: 'Semgrep 扫描完成，发现 8 个问题' },
    { time: '14:32:35', level: 'info', msg: '规则引擎执行...' },
    { time: '14:33:00', level: 'info', msg: '评分计算完成' },
    { time: '14:35:00', level: 'info', msg: '扫描完成，报告已生成' },
  ],
}

export default function ScanDetail() {
  const { scanId } = useParams()
  const navigate = useNavigate()
  const s = mockScan
  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/scans')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>
        返回扫描列表
      </Button>
      <Card sx={{ borderRadius: 2, mb: 2.5 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
            <Typography variant="h5" sx={{ fontWeight: 600 }}>{s.id}: {s.project}</Typography>
            <Box sx={{ display: 'flex', gap: 1 }}>
              <Button variant="outlined" startIcon={<RefreshIcon />} size="small" sx={{ textTransform: 'none', borderRadius: 6 }}>重新扫描</Button>
              <Button variant="contained" size="small" sx={{ textTransform: 'none', borderRadius: 6 }} onClick={() => navigate('/scans/' + scanId + '/result')}>查看结果</Button>
            </Box>
          </Box>
          <Grid container spacing={2}>
            <Grid item xs={4} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>状态</Typography>
              <Chip label={s.status === 'completed' ? '已完成' : s.status} size="small" sx={{ bgcolor: '#f6ffed', color: '#52C41A', fontSize: 11, mt: 0.3, display: 'block', width: 'fit-content' }} />
            </Grid>
            <Grid item xs={4} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>进度</Typography>
              <LinearProgress variant="determinate" value={s.progress} sx={{ mt: 0.5, height: 6, borderRadius: 3 }} />
            </Grid>
            <Grid item xs={4} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>引擎</Typography>
              <Typography variant="body2" sx={{ fontWeight: 500, fontSize: 13 }}>{s.engine}</Typography>
            </Grid>
            <Grid item xs={3} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>组件</Typography>
              <Typography variant="body2" sx={{ fontWeight: 500 }}>{s.components}</Typography>
            </Grid>
            <Grid item xs={3} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>发现</Typography>
              <Typography variant="body2" sx={{ fontWeight: 500, color: s.findings > 10 ? '#F5222D' : 'inherit' }}>{s.findings}</Typography>
            </Grid>
            <Grid item xs={3} sm={2}>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>综合评分</Typography>
              <Typography variant="body2" sx={{ fontWeight: 700, color: s.score < 60 ? '#F5222D' : '#52C41A' }}>{s.score}</Typography>
            </Grid>
          </Grid>
        </CardContent>
      </Card>
      <Card sx={{ borderRadius: 2 }}>
        <CardContent>
          <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1.5 }}>扫描日志</Typography>
          <List dense sx={{ bgcolor: '#FAFAFA', borderRadius: 1, maxHeight: 300, overflow: 'auto' }}>
            {s.logs.map((log, i) => (
              <ListItem key={i} sx={{ py: 0.3, borderBottom: '1px solid #f0f0f0' }}>
                <ListItemText primary={<Typography variant="caption" sx={{ fontFamily: 'monospace', fontSize: 12 }}>[{log.time}] {log.msg}</Typography>} />
              </ListItem>
            ))}
          </List>
        </CardContent>
      </Card>
    </Box>
  )
}
