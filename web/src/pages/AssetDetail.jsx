import React from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { RISK_COLORS } from '../utils'

const mockAsset = {
  id: '1', name: 'log4j-core', version: '2.14.1', ecosystem: 'Java',
  purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
  license: 'Apache 2.0', supplier: 'Apache Software Foundation',
  riskScore: 92, riskLevel: 'critical',
  vulnerabilities: [
    { cveId: 'CVE-2021-44228', severity: 'critical', cvss: 9.8, description: 'Log4Shell RCE 漏洞' },
    { cveId: 'CVE-2021-45105', severity: 'high', cvss: 7.5, description: 'DoS 拒绝服务漏洞' },
    { cveId: 'CVE-2021-44832', severity: 'medium', cvss: 6.6, description: 'JDBC Appender RCE' },
  ],
}

export default function AssetDetail() {
  const { assetId } = useParams()
  const navigate = useNavigate()
  const a = mockAsset
  const rc = RISK_COLORS[a.riskLevel] || {}

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/assets')} sx={{ textTransform: 'none', mb: 2, color: 'text.secondary' }}>返回资产列表</Button>
      <Grid container spacing={2.5}>
        <Grid item xs={12} md={8}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
                <Box>
                  <Typography variant="h5" sx={{ fontWeight: 600 }}>{a.name}</Typography>
                  <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.3 }}>{a.purl}</Typography>
                </Box>
                <Chip label={`风险 ${a.riskScore}`} size="small" sx={{ bgcolor: rc.bg, color: rc.text, fontWeight: 600, fontSize: 13, px: 1 }} />
              </Box>
              <Grid container spacing={2}>
                <Grid item xs={4}><Typography variant="caption" sx={{ color: 'text.secondary' }}>版本</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{a.version}</Typography></Grid>
                <Grid item xs={4}><Typography variant="caption" sx={{ color: 'text.secondary' }}>生态</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{a.ecosystem}</Typography></Grid>
                <Grid item xs={4}><Typography variant="caption" sx={{ color: 'text.secondary' }}>许可证</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{a.license}</Typography></Grid>
                <Grid item xs={6}><Typography variant="caption" sx={{ color: 'text.secondary' }}>供应商</Typography><Typography variant="body2" sx={{ fontWeight: 500 }}>{a.supplier}</Typography></Grid>
              </Grid>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2, height: '100%' }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1.5 }}>安全评分</Typography>
              <Box sx={{ textAlign: 'center', py: 1 }}>
                <Typography variant="h2" sx={{ fontWeight: 700, color: rc.text }}>{a.riskScore}</Typography>
                <Chip label={a.riskLevel === 'critical' ? '极危' : a.riskLevel} size="small" sx={{ bgcolor: rc.bg, color: rc.text, fontWeight: 600, mt: 0.5 }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1.5 }}>关联漏洞</Typography>
              <TableContainer>
                <Table size="small">
                  <TableHead>
                    <TableRow>
                      <TableCell>CVE ID</TableCell>
                      <TableCell>严重程度</TableCell>
                      <TableCell>CVSS</TableCell>
                      <TableCell>描述</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {a.vulnerabilities.map((v, i) => {
                      const rc2 = RISK_COLORS[v.severity] || {}
                      return (
                        <TableRow key={i}>
                          <TableCell><Typography variant="body2" sx={{ color: '#1677FF', fontWeight: 500, fontSize: 13 }}>{v.cveId}</Typography></TableCell>
                          <TableCell><Chip label={v.severity} size="small" sx={{ bgcolor: rc2.bg, color: rc2.text, fontSize: 11 }} /></TableCell>
                          <TableCell>{v.cvss}</TableCell>
                          <TableCell><Typography variant="body2" sx={{ fontSize: 13 }}>{v.description}</Typography></TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </TableContainer>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}
