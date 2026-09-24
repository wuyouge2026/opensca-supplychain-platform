import React from 'react'
import { useParams, useNavigate } from 'react-router-dom'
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
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import CheckCircleIcon from '@mui/icons-material/CheckCircle'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'

const mockControl = {
  id: '8.1.4', name: '入侵防范', severity: '严重', status: '不符合',
  description: '应检测和防范恶意代码和攻击行为',
  evaluationItems: [
    '应能够检测恶意代码和未知攻击',
    '应能够对关键程序进行完整性检测',
  ],
  matchedRules: ['MALICIOUS_001', 'AI_MALICIOUS_001'],
  relatedFindings: [
    { rule: 'MALICIOUS_001', desc: '检测到恶意包 event-stream@3.3.6', severity: 'critical' },
    { rule: 'AI_MALICIOUS_001', desc: 'AI模型分析发现可疑行为', severity: 'high' },
    { rule: 'CN_VULN_001', desc: 'CNNVD-2024-1234 漏洞匹配', severity: 'medium' },
  ],
  recommendation: '建议升级至最新版本，启用运行时安全监控，定期执行恶意代码扫描。',
}

export default function ComplianceDetail() {
  const { controlId } = useParams()
  const navigate = useNavigate()
  const c = mockControl
  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/compliance')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回合规中心</Button>
      <Grid container spacing={2.5}>
        <Grid item xs={12} md={8}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
                <Box>
                  <Typography variant="h5" sx={{ fontWeight: 600 }}>{c.name}</Typography>
                  <Box sx={{ display: 'flex', gap: 1, mt: 0.5 }}>
                    <Chip label={c.id} size="small" sx={{ bgcolor: 'rgba(45, 107, 230, 0.10)', color: '#2D6BE6', fontSize: 11 }} />
                    <Chip label={c.severity} size="small" sx={{ bgcolor: 'rgba(255, 51, 51, 0.10)', color: '#E62D2D', fontSize: 11 }} />
                    <Chip label={c.status} size="small" sx={{ bgcolor: 'rgba(255, 51, 51, 0.10)', color: '#FF3333', fontSize: 11 }} />
                  </Box>
                </Box>
                <Button variant="contained" size="small" aria-label="compliance-view-remediation" onClick={() => navigate('/remediation-drafts')} sx={{ textTransform: 'none', borderRadius: 6 }}>查看整改建议</Button>
              </Box>
              <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2 }}>{c.description}</Typography>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>评估项</Typography>
              <List dense>
                {c.evaluationItems.map((item, i) => (
                  <ListItem key={i} sx={{ py: 0.3 }}>
                    <ListItemIcon sx={{ minWidth: 28 }}><WarningAmberIcon sx={{ fontSize: 16, color: '#FF8000' }} /></ListItemIcon>
                    <ListItemText primary={item} primaryTypographyProps={{ fontSize: 13 }} />
                  </ListItem>
                ))}
              </List>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1, mt: 2 }}>关联发现</Typography>
              <List dense>
                {c.relatedFindings.map((f, i) => (
                  <ListItem key={i} sx={{ py: 0.3 }}>
                    <ListItemIcon sx={{ minWidth: 28 }}><CheckCircleIcon sx={{ fontSize: 16, color: '#FF3333' }} /></ListItemIcon>
                    <ListItemText primary={f.desc} secondary={`${f.rule} | ${f.severity}`}
                      primaryTypographyProps={{ fontSize: 13 }} secondaryTypographyProps={{ fontSize: 11 }} />
                  </ListItem>
                ))}
              </List>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>整改建议</Typography>
              <Typography variant="body2" sx={{ color: 'text.secondary' }}>{c.recommendation}</Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}