import React, { useState } from 'react'
import { useNavigate, useLocation } from 'react-router-dom'
import AppBar from '@mui/material/AppBar'
import Toolbar from '@mui/material/Toolbar'
import Avatar from '@mui/material/Avatar'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Drawer from '@mui/material/Drawer'
import IconButton from '@mui/material/IconButton'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemButton from '@mui/material/ListItemButton'
import ListItemIcon from '@mui/material/ListItemIcon'
import ListItemText from '@mui/material/ListItemText'
import Divider from '@mui/material/Divider'
import MenuIcon from '@mui/icons-material/Menu'
import DashboardIcon from '@mui/icons-material/Dashboard'
import SecurityIcon from '@mui/icons-material/Security'
import HistoryIcon from '@mui/icons-material/History'
import RuleIcon from '@mui/icons-material/Rule'
import SmartToyIcon from '@mui/icons-material/SmartToy'
import SettingsIcon from '@mui/icons-material/Settings'
import DnsIcon from '@mui/icons-material/Dns'

const drawerWidth = 240

const navItems = [
  { label: '总览', path: '/', icon: <DashboardIcon /> },
  { label: '扫描', path: '/scan', icon: <SecurityIcon /> },
  { label: '扫描历史', path: '/history', icon: <HistoryIcon /> },
  { label: '检测规则', path: '/rules', icon: <RuleIcon /> },
  { label: '外部引擎', path: '/engines', icon: <DnsIcon /> },
  { label: 'AI 检测', path: '/ai-detection', icon: <SmartToyIcon /> },
  { label: '设置', path: '/settings', icon: <SettingsIcon /> },
]

export default function Layout({ children }) {
  const navigate = useNavigate()
  const location = useLocation()
  const [mobileOpen, setMobileOpen] = useState(false)

  const isActive = (itemPath) => {
    if (itemPath === '/') return location.pathname === '/'
    return location.pathname.startsWith(itemPath)
  }

  const handleNav = (path) => {
    navigate(path)
    setMobileOpen(false)
  }

  const drawer = (
    <Box sx={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
      <Box
        sx={{
          px: 2.5,
          py: 2.5,
          display: 'flex',
          alignItems: 'center',
          gap: 1.5,
          cursor: 'pointer',
          borderBottom: '1px solid',
          borderColor: 'divider',
        }}
        onClick={() => navigate('/')}
      >
        <Avatar sx={{ bgcolor: '#2563eb', width: 36, height: 36, fontSize: 16 }}>
          S
        </Avatar>
        <Box>
          <Typography sx={{ fontWeight: 700, color: '#2563eb', fontSize: 16, lineHeight: 1.2 }}>
            OpenSCA
          </Typography>
          <Typography sx={{ fontSize: 11, color: 'text.secondary', lineHeight: 1.2 }}>
            供应链安全评估
          </Typography>
        </Box>
      </Box>
      <List sx={{ flexGrow: 1, px: 1, pt: 1 }}>
        {navItems.map((item) => {
          const active = isActive(item.path)
          return (
            <ListItem key={item.path} disablePadding sx={{ mb: 0.5 }}>
              <ListItemButton
                onClick={() => handleNav(item.path)}
                selected={active}
                sx={{
                  borderRadius: 2,
                  '&.Mui-selected': {
                    bgcolor: '#eff6ff',
                    color: '#2563eb',
                    '&:hover': { bgcolor: '#dbeafe' },
                    '& .MuiListItemIcon-root': { color: '#2563eb' },
                  },
                }}
              >
                <ListItemIcon sx={{ minWidth: 40, color: active ? '#2563eb' : '#64748b' }}>
                  {item.icon}
                </ListItemIcon>
                <ListItemText
                  primary={item.label}
                  primaryTypographyProps={{
                    fontSize: 14,
                    fontWeight: active ? 600 : 400,
                  }}
                />
              </ListItemButton>
            </ListItem>
          )
        })}
      </List>
      <Divider />
      <Box sx={{ px: 2.5, py: 2 }}>
        <Typography variant="caption" sx={{ color: 'text.secondary' }}>
          v3.0.0 | OpenSCA Scanner
        </Typography>
      </Box>
    </Box>
  )

  return (
    <Box sx={{ display: 'flex', minHeight: '100vh', bgcolor: '#f8fafc' }}>
      {/* Mobile hamburger */}
      <AppBar
        position="fixed"
        elevation={0}
        sx={{
          display: { md: 'none' },
          bgcolor: '#fff',
          borderBottom: '1px solid #e0e0e0',
        }}
      >
        <Toolbar>
          <IconButton edge="start" onClick={() => setMobileOpen(true)} sx={{ color: '#2563eb' }}>
            <MenuIcon />
          </IconButton>
          <Typography sx={{ color: '#2563eb', fontWeight: 600, ml: 1 }}>
            OpenSCA 安全扫描
          </Typography>
        </Toolbar>
      </AppBar>

      {/* Mobile drawer */}
      <Drawer
        variant="temporary"
        open={mobileOpen}
        onClose={() => setMobileOpen(false)}
        sx={{
          display: { xs: 'block', md: 'none' },
          '& .MuiDrawer-paper': { width: drawerWidth },
        }}
      >
        {drawer}
      </Drawer>

      {/* Desktop sidebar */}
      <Drawer
        variant="permanent"
        sx={{
          display: { xs: 'none', md: 'block' },
          width: drawerWidth,
          flexShrink: 0,
          '& .MuiDrawer-paper': {
            width: drawerWidth,
            bgcolor: '#fff',
            borderRight: '1px solid #e0e0e0',
          },
        }}
      >
        {drawer}
      </Drawer>

      {/* Main content */}
      <Box
        component="main"
        sx={{
          flexGrow: 1,
          px: { xs: 2, md: 4 },
          py: { xs: 8, md: 4 },
          maxWidth: '100%',
          overflow: 'auto',
        }}
      >
        <Container maxWidth="xl" sx={{ px: { xs: 0, md: 2 } }}>
          {children}
        </Container>
      </Box>
    </Box>
  )
}
