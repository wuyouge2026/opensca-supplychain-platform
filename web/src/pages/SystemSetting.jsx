import React, { useState } from 'react'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Grid from '@mui/material/Grid'
import TextField from '@mui/material/TextField'
import Button from '@mui/material/Button'
import Switch from '@mui/material/Switch'
import FormControlLabel from '@mui/material/FormControlLabel'
import Chip from '@mui/material/Chip'
import SaveIcon from '@mui/icons-material/Save'

export default function SystemSetting() {
  const [users] = useState([
    { username: 'admin', role: '管理员', status: '启用', lastLogin: '2026-06-13 14:25' },
    { username: 'user', role: '普通用户', status: '启用', lastLogin: '2026-06-13 11:45' },
  ])
  return (
    <Box>
      <Typography variant="h4" sx={{ fontWeight: 600, mb: 2.5 }}>系统设置</Typography>
      <Grid container spacing={2.5}>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="h6" sx={{ fontWeight: 600, mb: 2, fontSize: 16 }}>用户管理</Typography>
              {users.map((u, i) => (
                <Box key={i} sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', py: 1, borderBottom: i < users.length - 1 ? '1px solid #f0f0f0' : 'none' }}>
                  <Box>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>{u.username}</Typography>
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>{u.role}</Typography>
                  </Box>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                    <Chip label={u.status} size="small" sx={{ bgcolor: '#f6ffed', color: '#52C41A', fontSize: 10 }} />
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>{u.lastLogin}</Typography>
                  </Box>
                </Box>
              ))}
              <Button variant="outlined" size="small" sx={{ mt: 2, textTransform: 'none', borderRadius: 6 }}>管理用户</Button>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="h6" sx={{ fontWeight: 600, mb: 2, fontSize: 16 }}>系统配置</Typography>
              <Grid container spacing={2}>
                <Grid item xs={12}>
                  <TextField fullWidth size="small" label="JWT 密钥" defaultValue="********" type="password" />
                </Grid>
                <Grid item xs={6}>
                  <TextField fullWidth size="small" label="Token 过期时间" defaultValue="24" type="number" InputProps={{ endAdornment: <Typography variant="caption">小时</Typography> }} />
                </Grid>
                <Grid item xs={6}>
                  <TextField fullWidth size="small" label="最大扫描超时" defaultValue="300" type="number" InputProps={{ endAdornment: <Typography variant="caption">秒</Typography> }} />
                </Grid>
                <Grid item xs={12}>
                  <FormControlLabel control={<Switch defaultChecked />} label="启用审计日志" />
                </Grid>
                <Grid item xs={12}>
                  <FormControlLabel control={<Switch defaultChecked />} label="自动生成 SBOM" />
                </Grid>
                <Grid item xs={12}>
                  <Button variant="contained" startIcon={<SaveIcon />} sx={{ textTransform: 'none', borderRadius: 6 }}>保存配置</Button>
                </Grid>
              </Grid>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}
