import React from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Tabs from '@mui/material/Tabs'
import Tab from '@mui/material/Tab'
import Chip from '@mui/material/Chip'
import Button from '@mui/material/Button'
import Grid from '@mui/material/Grid'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'

function TabPanel({ children, value, index }) {
  return value === index ? <Box sx={{ py: 2 }}>{children}</Box> : null
}

export default function ProjectDetail() {
  const { projectId } = useParams()
  const navigate = useNavigate()
  const [tab, setTab] = React.useState(0)

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/projects')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>
        返回项目列表
      </Button>
      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <Box>
              <Typography variant="h4" sx={{ fontWeight: 600 }}>{projectId}</Typography>
              <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.5 }}>最后扫描: 2026-06-13 14:30</Typography>
            </Box>
            <Box sx={{ display: 'flex', gap: 1 }}>
              <Button variant="contained" sx={{ textTransform: 'none', borderRadius: 6 }}>发起扫描</Button>
              <Button variant="outlined" sx={{ textTransform: 'none', borderRadius: 6 }}>生成报告</Button>
            </Box>
          </Box>
        </CardContent>
      </Card>
      <Card sx={{ borderRadius: 2 }}>
        <Tabs value={tab} onChange={(e, v) => setTab(v)} sx={{ px: 2, borderBottom: '1px solid', borderColor: 'divider' }}>
          {['概览', '扫描', '资产', 'SBOM', '风险', '成员', '证据'].map((t, i) => (
            <Tab key={i} label={t} sx={{ textTransform: 'none', fontSize: 14, fontWeight: 500 }} />
          ))}
        </Tabs>
        <CardContent>
          <TabPanel value={tab} index={0}>
            <Grid container spacing={2}>
              {[
                { label: '总扫描次数', value: '12' }, { label: '组件数', value: '156' },
                { label: '风险数', value: '23' }, { label: '综合评分', value: '72' },
              ].map((s, i) => (
                <Grid item xs={6} sm={3} key={i}>
                  <Card variant="outlined" sx={{ borderRadius: 2 }}>
                    <CardContent sx={{ textAlign: 'center', py: 2 }}>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{s.label}</Typography>
                      <Typography variant="h4" sx={{ fontWeight: 700, color: '#1677FF', mt: 0.5 }}>{s.value}</Typography>
                    </CardContent>
                  </Card>
                </Grid>
              ))}
            </Grid>
          </TabPanel>
          <TabPanel value={tab} index={1}>扫描列表</TabPanel>
          <TabPanel value={tab} index={2}>资产清单</TabPanel>
          <TabPanel value={tab} index={3}>SBOM 清单</TabPanel>
          <TabPanel value={tab} index={4}>风险列表</TabPanel>
          <TabPanel value={tab} index={5}>项目成员</TabPanel>
          <TabPanel value={tab} index={6}>证据文件</TabPanel>
        </CardContent>
      </Card>
    </Box>
  )
}
