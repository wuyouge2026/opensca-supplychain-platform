import React from 'react'
import { useNavigate, useLocation } from 'react-router-dom'
import AppBar from '@mui/material/AppBar'
import Toolbar from '@mui/material/Toolbar'
import Tabs from '@mui/material/Tabs'
import Tab from '@mui/material/Tab'
import Avatar from '@mui/material/Avatar'
import Box from '@mui/material/Box'
import Container from '@mui/material/Container'
import Typography from '@mui/material/Typography'

const navItems = [
  { label: '总览', path: '/' },
  { label: '扫描', path: '/scan' },
  { label: '历史', path: '/history' },
  { label: '设置', path: '/settings' },
]

export default function Layout({ children }) {
  const navigate = useNavigate()
  const location = useLocation()

  const currentTab = navItems.findIndex(item => item.path === location.pathname)

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', minHeight: '100vh', bgcolor: '#f5f5f5' }}>
      <AppBar position="static" elevation={0} sx={{ bgcolor: '#fff', borderBottom: '1px solid #e0e0e0' }}>
        <Toolbar sx={{ px: { xs: 2, md: 4 } }}>
          <Typography
            variant="h6"
            sx={{ color: '#2563eb', fontWeight: 600, mr: 4, cursor: 'pointer', whiteSpace: 'nowrap' }}
            onClick={() => navigate('/')}
          >
            OpenSCA 安全扫描
          </Typography>
          <Tabs
            value={currentTab >= 0 ? currentTab : 0}
            onChange={(_, v) => navigate(navItems[v].path)}
            sx={{ flexGrow: 1 }}
            textColor="primary"
            indicatorColor="primary"
          >
            {navItems.map(item => (
              <Tab key={item.path} label={item.label} sx={{ fontWeight: 500 }} />
            ))}
          </Tabs>
          <Avatar sx={{ bgcolor: '#2563eb', width: 36, height: 36, fontSize: 16, cursor: 'pointer' }}>
            管
          </Avatar>
        </Toolbar>
      </AppBar>
      <Container maxWidth="xl" sx={{ mt: 3, mb: 4, flexGrow: 1 }}>
        {children}
      </Container>
    </Box>
  )
}
