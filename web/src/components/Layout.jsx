import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { TOOL_INVENTORY } from '../constants/toolInventory';
import { recordNavClick } from '../utils/navTelemetry';
import LanguageIcon from '@mui/icons-material/Language'
import { useI18n } from '../lib/i18n';
import AppBar from '@mui/material/AppBar'
import Toolbar from '@mui/material/Toolbar'
import Avatar from '@mui/material/Avatar'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Container from '@mui/material/Container'
import Drawer from '@mui/material/Drawer'
import IconButton from '@mui/material/IconButton'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemButton from '@mui/material/ListItemButton'
import ListItemIcon from '@mui/material/ListItemIcon'
import ListItemText from '@mui/material/ListItemText'
import Divider from '@mui/material/Divider'
import Chip from '@mui/material/Chip'
import Badge from '@mui/material/Badge'
import Tooltip from '@mui/material/Tooltip'
import TextField from '@mui/material/TextField'
import InputAdornment from '@mui/material/InputAdornment'
import Collapse from '@mui/material/Collapse'
import Menu from '@mui/material/Menu'
import MenuItem from '@mui/material/MenuItem'
// Icons
import MenuIcon from '@mui/icons-material/Menu'
import ExpandLessIcon from '@mui/icons-material/ExpandLess'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import ArrowForwardIcon from '@mui/icons-material/ArrowForward'
import DashboardIcon from '@mui/icons-material/Dashboard'
import FolderOpenIcon from '@mui/icons-material/FolderOpen'
import CloudUploadIcon from '@mui/icons-material/CloudUpload'
import Inventory2Icon from '@mui/icons-material/Inventory2'
import PeopleIcon from '@mui/icons-material/People'
import DescriptionIcon from '@mui/icons-material/Description'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'
import AccountTreeIcon from '@mui/icons-material/AccountTree'
import RateReviewIcon from '@mui/icons-material/RateReview'
import AssessmentIcon from '@mui/icons-material/Assessment'
import FolderZipIcon from '@mui/icons-material/FolderZip'
import VerifiedIcon from '@mui/icons-material/Verified'
import GavelIcon from '@mui/icons-material/Gavel'
import HistoryIcon from '@mui/icons-material/History'
import SettingsIcon from '@mui/icons-material/Settings'

// AI Copilot：全局右侧浮层对话窗（任意页面可用，上下文由服务端按资源 id 取数）
import CopilotDrawer from './CopilotDrawer'
import NavBreadcrumb from './NavBreadcrumb'
// 全局客户切换器（2026-11 多客户隔离）："数据随客户走"的交互入口
import CustomerSwitcher from './CustomerSwitcher'
import DarkModeIcon from '@mui/icons-material/DarkMode'
import LightModeIcon from '@mui/icons-material/LightMode'
import SettingsBrightnessIcon from '@mui/icons-material/SettingsBrightness'
import NotificationsIcon from '@mui/icons-material/Notifications'
import SearchIcon from '@mui/icons-material/Search'
import ScienceIcon from '@mui/icons-material/Science'
import RuleIcon from '@mui/icons-material/Rule'
import SmartToyIcon from '@mui/icons-material/SmartToy'
import PrecisionManufacturingIcon from '@mui/icons-material/PrecisionManufacturing'
import BuildCircleIcon from '@mui/icons-material/BuildCircle'

const drawerWidth = 256

// 主色跟随主题 CSS 变量层（styles/theme.css）：浅 #3266e3 / 深 #81a7ff。
// MUI sx 里读不到 CSS 变量的运行时值，组件内用 accent(effectiveTheme) 取色。
const ACCENT_LIGHT = '#3266e3'
const ACCENT_DARK = '#81a7ff'

// ===== 导航分组（2026-11-03 流程化调整：登录 → 客户中心 → 项目中心 → 评估交付闭环 → 系统） =====
  // 结构：3 个一级组；项目中心组内以 section 二级子组呈现流程层级（评估与交付 / 技术检测 / 风险与处置）。
  // 2026-11-04 调序：技术检测提到评估与交付首位（先扫描后评估的流程顺序），检查表评估次之。
// 路由零改动；子组为纯分组标题（不可导航），页面入口全部为叶子项。
export const navGroups = [
  {
    label: '客户中心',
    icon: <PeopleIcon />,
    items: [
      { label: '仪表板', path: '/', icon: <DashboardIcon /> },
      // 企业仪表盘已并入仪表板（2026-11-04）：/enterprise 重定向到 /
      {
        label: '项目中心', section: true, path: '/projects',
        children: [
      {
        label: '评估与交付', section: true,
        children: [
      {
        label: '技术检测', section: true,
        children: [
          { label: '扫描中心', path: '/scans', icon: <CloudUploadIcon />,
            children: [
              { label: '批量扫描', path: '/scans/batch' },
              { label: '扫描历史', path: '/scans/history' },
            ] },
          { label: '工具与引擎', path: '/tools', icon: <BuildCircleIcon />,
            // 有正文的工具（能力卡 / 运维说明）各自一个入口；其余只在总览里列出
            children: TOOL_INVENTORY.filter((item) => (item.nav || '').startsWith('/tools/')).map((item) => ({
              label: item.navLabel || item.name,
              path: item.nav,
            })) },
        ],
      },
          { label: '检查表评估', path: '/checklist', icon: <AssessmentIcon />,
            children: [{ label: '评估作业', path: '/checklist/assessments' }] },
          { label: '合规中心', path: '/compliance', icon: <VerifiedIcon /> },
          { label: '许可证策略', path: '/license-policy', icon: <GavelIcon /> },
      {
        label: '风险与处置', section: true,
        children: [
          { label: '风险中心', path: '/risks', icon: <WarningAmberIcon /> },
          { label: '供应链拓扑', path: '/topology', icon: <AccountTreeIcon /> },
          { label: '复核与复测', path: '/reviews', icon: <RateReviewIcon />,
            children: [{ label: '复测中心', path: '/retests' }] },
          { label: '修复建议草稿', path: '/remediation-drafts', icon: <RateReviewIcon /> },
        ],
      },
          { label: '报告中心', path: '/reports', icon: <AssessmentIcon /> },
          { label: '证据中心', path: '/evidence', icon: <FolderZipIcon /> },
        ],
      },
        ],
      },
      { label: '供应商中心', path: '/suppliers', icon: <PeopleIcon /> },
      { label: 'SBOM 中心', path: '/sbom', icon: <DescriptionIcon /> },
      { label: '二进制制品', path: '/binary', icon: <Inventory2Icon /> },
      { label: '资产中心', path: '/assets', icon: <Inventory2Icon /> },
    ],
  },
  {
    label: '系统', adminOnly: true, icon: <SettingsIcon />,
    items: [
      { label: 'AI 大模型配置', path: '/ai-config', icon: <SmartToyIcon /> },
      { label: '审计中心', path: '/audit', icon: <HistoryIcon /> },
      { label: '系统设置', path: '/settings', icon: <SettingsIcon /> },
    ],
  },
]

// 系统设置已并入「系统」分组（2026-11 导航重组），底部不再单独挂管理区块。

function getSystemTheme() {
  if (typeof window === 'undefined') return 'light'
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

export default function Layout({ children, mode, onToggleTheme }) {
  const navigate = useNavigate()
  const location = useLocation()
  const { lang, setLanguage } = useI18n()
  const [mobileOpen, setMobileOpen] = useState(false)
  const [themeMenuAnchor, setThemeMenuAnchor] = useState(null)
  const [searchQuery, setSearchQuery] = useState('')
  const [themeMode, setThemeMode] = useState(mode)

  useEffect(() => { setThemeMode(mode) }, [mode])

  const isActive = (itemPath) => {
    if (itemPath === '/') return location.pathname === '/'
    return location.pathname.startsWith(itemPath)
  }

  const handleNav = (path) => {
    navigate(path)
    setMobileOpen(false)
  }

  // ── 分组折叠（两级下拉）：一级组与二级子组均可展开/收起；路由变化时
  //    自动展开当前路由所在的一级组与二级子组，保证高亮项始终可见。
  const [expandedGroups, setExpandedGroups] = useState(() => new Set())
  const [expandedSections, setExpandedSections] = useState(() => new Set())
  // 叶子项子级（评估作业/批量扫描/工具引擎子项等）与组同级受控：点击上一级才展示
  const [expandedItems, setExpandedItems] = useState(() => new Set())

  const entryActive = (entry) => (entry.path && isActive(entry.path)) ||
    (entry.children || []).some(entryActive)

  const isGroupActive = (group) => group.items.some(entryActive)

  // 2026-11-04 交互调整：导航改为纯手动展开/收起——下一级目录只在点击上一级目录后展示，
  // 不再随路由自动展开激活链。位置感由父级链的绿色高亮保证（组/子组标题在子项激活时仍变绿）。

  const toggleKey = (setter) => (key) => {
    setter((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }
  const toggleGroup = toggleKey(setExpandedGroups)
  const toggleSection = toggleKey(setExpandedSections)
  const toggleItem = toggleKey(setExpandedItems)

  const handleSearch = useCallback((e) => {
    if (e.key === 'Enter' && searchQuery.trim()) {
      navigate(`/risks?q=${encodeURIComponent(searchQuery.trim())}`)
      setSearchQuery('')
    }
  }, [searchQuery, navigate])

  const handleThemeChange = (newMode) => {
    setThemeMode(newMode)
    if (newMode === 'system') {
      const sys = getSystemTheme()
      if (onToggleTheme && sys !== mode) onToggleTheme()
    } else if (onToggleTheme && newMode !== mode) {
      onToggleTheme()
    }
    setThemeMenuAnchor(null)
  }

  const effectiveTheme = themeMode === 'system' ? getSystemTheme() : themeMode

  // 视觉体系移植（2026-12-08）：theme.css 用 body[theme-mode] 驱动 CSS 变量层，
  // Layout 作为唯一持有生效主题的组件，负责把 resolved 主题同步到 body。
  // App.jsx 的 createTheme 消费同一组色值，两边（MUI 组件 / CSS 变量）同时换肤。
  useEffect(() => {
    document.body.setAttribute('theme-mode', effectiveTheme)
    return () => document.body.removeAttribute('theme-mode')
  }, [effectiveTheme])

  // ── 角色权限过滤（R4）：系统组仅 ADMIN 可见；未知/空角色按最小权限处理
  const currentUser = (() => {
    try {
      return JSON.parse(localStorage.getItem('user') || '{}')
    } catch {
      return {}
    }
  })()
  const accent = effectiveTheme === 'dark' ? ACCENT_DARK : ACCENT_LIGHT
  const roleKey = String(currentUser.role || '').toLowerCase()
  const isAdmin = roleKey === 'admin'
  const visibleGroups = navGroups.filter((g) => !g.adminOnly || isAdmin)

  // section 节点递归渲染：secKey 含完整祖先路径（保证唯一，并与自动展开链一致）
  const renderEntry = (prefix, entry, depth) => {
    if (entry.section) {
      const secKey = `${prefix}/${entry.label}`
      const secExpanded = expandedSections.has(secKey)
      const secActive = (entry.path && isActive(entry.path)) ||
        (entry.children || []).some(entryActive)
      const pad = 2 + depth * 2
      return (
        <React.Fragment key={secKey}>
          <ListItemButton
            onClick={() => toggleSection(secKey)}
            sx={{
              pl: pad + 2, pr: entry.path ? 0 : 2, py: 0, borderRadius: 0, minHeight: 34,
              '&:hover': { bgcolor: effectiveTheme === 'dark' ? 'rgba(167,184,215,0.06)' : 'var(--os-fill-0)' },
            }}
          >
            <Typography
              data-testid={`nav-section-${secKey}`}
              noWrap
              sx={{
                flexGrow: 1,
                fontSize: 14,
                fontWeight: 500,
                color: secActive ? accent : 'text.primary',
              }}
            >
              {entry.label}
            </Typography>
            {entry.path && (
              <IconButton
                size="small"
                aria-label={`进入${entry.label}`}
                onClick={(e) => { e.stopPropagation(); navigate(entry.path) }}
                sx={{ color: 'primary.main', mr: 1 }}
              >
                <ArrowForwardIcon sx={{ fontSize: 14 }} />
              </IconButton>
            )}
            {secExpanded
              ? <ExpandLessIcon sx={{ fontSize: 14, color: 'text.secondary' }} />
              : <ExpandMoreIcon sx={{ fontSize: 14, color: 'text.secondary' }} />}
          </ListItemButton>
          <Collapse in={secExpanded} timeout="auto" unmountOnExit>
            <List dense disablePadding>
              {(entry.children || []).map(child => renderEntry(secKey, child, depth + 1))}
            </List>
          </Collapse>
        </React.Fragment>
      )
    }
    // 叶子项子级已在 renderNavItem 内受控渲染（Collapse），不再无条件直出
    return renderNavItem(entry, depth)
  }

  const renderNavItem = (item, depth = 0) => {
    const active = isActive(item.path)
    const children = item.children || []
    const hasChildren = children.length > 0
    const expanded = expandedItems.has(item.path)
    // 子级激活时父项保持绿色（位置感）：即使子级被手动收起也能看出当前在哪条链上
    const childActive = hasChildren && children.some(entryActive)
    const lit = active || childActive
    const hasIcon = Boolean(item.icon)
    // 2026-11-04 单行优化：缩进步由 3 收窄到 2；无图标子项不渲染占位容器，
    // 文字与父项文字左缘对齐（父 = 缩进 + 图标容器），避免深层级被挤出换行
    const pl = hasIcon ? 3 + depth * 2 : 3 + depth * 2 + 3.5
    return (
      <ListItem key={item.path} disablePadding sx={{ mb: 0.2, display: 'block' }}>
        <ListItemButton
          onClick={() => {
            recordNavClick(item.path, item.label)   // R5 埋点：仅页面项跳转（旁路，异常不影响导航）
            // 有子级：点击 = 跳转 + 切换子级展示（2026-11-04 纯手动展开，含叶子项子级）
            if (hasChildren) toggleItem(item.path)
            handleNav(item.path)
          }}
          selected={active}
          sx={{
            pl,
            pr: 1.5,
            py: 0,
            borderRadius: 0,
            mx: 0,
            transition: 'background-color 0.15s ease',
            minHeight: 40,
            // 微信公众号风格：选中 = 绿色文字，无底色块、无左侧色条；hover 浅灰全宽行
            '&.Mui-selected': {
              bgcolor: 'transparent',
              color: accent,
              '&:hover': { bgcolor: effectiveTheme === 'dark' ? 'rgba(167,184,215,0.06)' : 'var(--os-fill-0)' },
              '& .MuiListItemIcon-root': { color: accent },
            },
            '&:hover:not(.Mui-selected)': {
              bgcolor: effectiveTheme === 'dark' ? 'rgba(167,184,215,0.06)' : 'var(--os-fill-0)',
            },
          }}
        >
          {hasIcon && (
            <ListItemIcon
              sx={{
                minWidth: depth > 0 ? 28 : 34,
                color: lit ? accent : '#585858',
                '& .MuiSvgIcon-root': { fontSize: depth > 0 ? 16 : 18 },
              }}
            >
              {item.icon}
            </ListItemIcon>
          )}
          <ListItemText
            primary={item.label}
            primaryTypographyProps={{
              noWrap: true,
              fontSize: 14,
              fontWeight: lit ? 600 : 400,
              color: childActive && !active ? accent : undefined,
            }}
          />
          {hasChildren && (expanded
            ? <ExpandLessIcon sx={{ fontSize: 14, color: 'text.secondary' }} />
            : <ExpandMoreIcon sx={{ fontSize: 14, color: 'text.secondary' }} />)}
        </ListItemButton>
        {hasChildren && (
          <Collapse in={expanded} timeout="auto" unmountOnExit>
            <List dense disablePadding component="div">
              {children.map(child => renderNavItem(child, depth + 1))}
            </List>
          </Collapse>
        )}
      </ListItem>
    )
  }

  const drawer = (
    <Box sx={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
      {/* Brand（参考设计品牌区：主色点缀 + 版本胶囊；主题切换在底部用户区） */}
      <Box
        sx={{
          px: 2.5,
          flex: '0 0 76px',
          display: 'flex',
          alignItems: 'center',
          gap: 1.5,
          cursor: 'pointer',
        }}
        onClick={() => navigate('/')}
        aria-label="OpenSCA"
      >
        <Avatar sx={{ bgcolor: accent, width: 30, height: 30, fontSize: 14, fontWeight: 700, borderRadius: '8px' }}>
          S
        </Avatar>
        <Box sx={{ minWidth: 0 }}>
          <Typography sx={{ fontWeight: 750, color: 'text.primary', fontSize: 17, letterSpacing: '-0.6px', lineHeight: 1.2, whiteSpace: 'nowrap' }}>
            OpenSCA<span style={{ color: 'var(--os-accent)' }}>·评估</span>
          </Typography>
          <Typography sx={{ fontSize: 11, color: 'text.secondary', lineHeight: 1.3, whiteSpace: 'nowrap' }}>
            供应链安全评估
          </Typography>
        </Box>
      </Box>

      {/* Nav */}
      <Box sx={{ flexGrow: 1, overflow: 'auto', py: 1 }}>
        {visibleGroups.map((group, gi) => {
          const expanded = expandedGroups.has(group.label)
          return (
            <Box key={group.label} sx={{ mb: 0 }}>
              {gi > 0 && (
                <Divider sx={{ mx: 2, my: 0.5, borderColor: 'var(--os-border)' }} />
              )}
              <ListItemButton
                onClick={() => toggleGroup(group.label)}
                sx={{
                  px: 2, py: 0, borderRadius: 0, minHeight: 40,
                  '&:hover': { bgcolor: effectiveTheme === 'dark' ? 'rgba(167,184,215,0.06)' : 'var(--os-fill-0)' },
                }}
              >
                <ListItemIcon sx={{ minWidth: 34, color: isGroupActive(group) ? accent : '#585858', '& .MuiSvgIcon-root': { fontSize: 18 } }}>
                  {group.icon}
                </ListItemIcon>
                <Typography
                  data-testid={`nav-group-${group.label}`}
                  noWrap
                  sx={{
                    flexGrow: 1,
                    fontSize: 14,
                    fontWeight: 500,
                    color: isGroupActive(group) ? accent : 'text.primary',
                  }}
                >
                  {group.label}
                </Typography>
                {expanded
                  ? <ExpandLessIcon sx={{ fontSize: 16, color: 'text.secondary' }} />
                  : <ExpandMoreIcon sx={{ fontSize: 16, color: 'text.secondary' }} />}
              </ListItemButton>
              <Collapse in={expanded} timeout="auto" unmountOnExit>
                <List dense disablePadding>
                  {group.items.map(item => renderEntry(group.label, item, 0))}
                </List>
              </Collapse>
            </Box>
          )
        })}
      </Box>

      <Divider />
      {/* User */}
      <Box sx={{ px: 2, py: 1.5, display: 'flex', alignItems: 'center', gap: 1 }}>
        <Avatar sx={{ width: 32, height: 32, bgcolor: '#722ed1', fontSize: 13, cursor: 'pointer' }}>
          A
        </Avatar>
        <Box sx={{ flexGrow: 1 }}>
          <Typography variant="body2" sx={{ fontWeight: 600, fontSize: 13 }}>
            {currentUser.username || currentUser.name || 'admin'}
          </Typography>
          <Chip
            label={isAdmin ? '管理员' : (currentUser.role || '用户')}
            size="small"
            sx={{ height: 16, fontSize: 9, bgcolor: effectiveTheme === 'dark' ? 'var(--os-accent-light)' : '#edf2ff', color: 'var(--os-accent)' }}
          />
        </Box>
        <Tooltip title="主题">
          <IconButton size="small" onClick={(e) => setThemeMenuAnchor(e.currentTarget)} sx={{ color: '#8c8c8c' }}>
            {themeMode === 'system' ? <SettingsBrightnessIcon fontSize="small" /> :
             themeMode === 'dark' ? <DarkModeIcon fontSize="small" /> : <LightModeIcon fontSize="small" />}
          </IconButton>
        </Tooltip>
        <Menu
          anchorEl={themeMenuAnchor}
          open={Boolean(themeMenuAnchor)}
          onClose={() => setThemeMenuAnchor(null)}
          transformOrigin={{ horizontal: 'right', vertical: 'top' }}
          anchorOrigin={{ horizontal: 'right', vertical: 'bottom' }}
        >
          <MenuItem onClick={() => handleThemeChange('light')} selected={themeMode === 'light'}>
            <LightModeIcon fontSize="small" sx={{ mr: 1 }} /> 浅色
          </MenuItem>
          <MenuItem onClick={() => handleThemeChange('dark')} selected={themeMode === 'dark'}>
            <DarkModeIcon fontSize="small" sx={{ mr: 1 }} /> 深色
          </MenuItem>
          <MenuItem onClick={() => handleThemeChange('system')} selected={themeMode === 'system'}>
            <SettingsBrightnessIcon fontSize="small" sx={{ mr: 1 }} /> 跟随系统
          </MenuItem>
          <Divider />
          {/* 语言切换（阶段 C 基础设施示范点）：词条走静态包，切换即时生效；
              业务页面暂未接 t()，此处先提供能力与状态展示。 */}
          <MenuItem onClick={() => setLanguage(lang === 'zh-CN' ? 'en-US' : 'zh-CN')}>
            <LanguageIcon fontSize="small" sx={{ mr: 1 }} />
            <Typography variant="body2" sx={{ color: 'text.secondary' }}>
              {lang === 'zh-CN' ? '切换到 English' : '切换到 简体中文'}
            </Typography>
          </MenuItem>
          <Divider />
          <MenuItem onClick={() => { localStorage.removeItem('token'); localStorage.removeItem('user'); window.location.href = '/login'; }}>
            <span style={{ color: '#F5222D' }}>退出登录</span>
          </MenuItem>
        </Menu>
      </Box>
    </Box>
  )

  return (
    <Box sx={{ display: 'flex', minHeight: '100vh', bgcolor: 'var(--os-bg-page)' }}>
      {/* Mobile header */}
      <AppBar position="fixed" elevation={0} sx={{
        display: { md: 'none' },
        bgcolor: 'var(--os-nav-bg)',
        borderBottom: '1px solid', borderColor: 'divider',
      }}>
        <Toolbar sx={{ gap: 1 }}>
          <IconButton edge="start" onClick={() => setMobileOpen(true)} sx={{ color: 'primary.main' }}>
            <MenuIcon />
          </IconButton>
          <Typography sx={{ color: 'primary.main', fontWeight: 600, flexGrow: 1, fontSize: 15 }}>
            OpenSCA 安全扫描
          </Typography>
          <TextField
            size="small"
            placeholder="搜索..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={handleSearch}
            sx={{ width: 140, '& .MuiOutlinedInput-root': { bgcolor: 'var(--os-fill-0)', borderRadius: 2, fontSize: 13, '& fieldset': { border: 'none' } } }}
            InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ fontSize: 16, color: '#8c8c8c' }} /></InputAdornment> }}
          />
          <IconButton size="small" sx={{ color: '#8c8c8c' }}>
            <Badge badgeContent={3} color="error" variant="dot"><NotificationsIcon fontSize="small" /></Badge>
          </IconButton>
        </Toolbar>
      </AppBar>

      <Drawer variant="temporary" open={mobileOpen} onClose={() => setMobileOpen(false)}
        sx={{ display: { xs: 'block', md: 'none' }, '& .MuiDrawer-paper': { width: drawerWidth } }}>
        {drawer}
      </Drawer>

      <Drawer variant="permanent" sx={{
        display: { xs: 'none', md: 'block' }, width: drawerWidth, flexShrink: 0,
        '& .MuiDrawer-paper': { width: drawerWidth, bgcolor: 'var(--os-nav-bg)', borderRight: '1px solid', borderColor: 'divider' },
      }}>
        {drawer}
      </Drawer>

      {/* Main */}
      <Box component="main" sx={{ flexGrow: 1, display: 'flex', flexDirection: 'column', minHeight: '100vh' }}>
        {/* Top bar */}
        <Box sx={{
          display: { xs: 'none', md: 'flex' }, alignItems: 'center', justifyContent: 'space-between',
          px: 3, py: 1, borderBottom: '1px solid', borderColor: 'divider',
          bgcolor: effectiveTheme === 'dark' ? 'rgba(17,22,32,0.85)' : 'rgba(255,255,255,0.85)',
          backdropFilter: 'blur(20px)', position: 'sticky', top: 0, zIndex: 10,
        }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, flex: 1 }}>
            <CustomerSwitcher />
            <TextField
              size="small" placeholder="搜索组件、CVE、项目..." fullWidth
              value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)}
              onKeyDown={handleSearch}
              sx={{ '& .MuiOutlinedInput-root': { bgcolor: 'var(--os-fill-0)', borderRadius: 3, fontSize: 13, transition: 'all 0.2s', '&:hover': { bgcolor: 'var(--os-fill-1)' }, '&.Mui-focused': { bgcolor: '#fff', boxShadow: '0 0 0 2px rgba(22,119,255,0.15)' }, '& fieldset': { border: 'none' } } }}
              InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ fontSize: 18, color: '#8c8c8c' }} /></InputAdornment> }}
            />
          </Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
            <Tooltip title="通知"><IconButton size="small" sx={{ color: '#8c8c8c' }}>
              <Badge badgeContent={3} color="error"><NotificationsIcon fontSize="small" /></Badge>
            </IconButton></Tooltip>
            <Typography variant="caption" sx={{ color: 'text.secondary', mx: 0.5 }}>v3.0.0</Typography>
          </Box>
        </Box>

        {/* 全局面包屑（R3）：层级越深越需要位置感；浅层页面组件自身返回 null */}
        <NavBreadcrumb />

        <Box sx={{ flexGrow: 1, px: { xs: 2, md: 3 }, py: { xs: 2, md: 2.5 }, maxWidth: '100%', overflow: 'auto' }}>
          <Container maxWidth="xl" sx={{ px: { xs: 0, md: 1 } }}>
            {children}
          </Container>
        </Box>

        {/* AI Copilot：全局右侧浮层对话窗 */}
        <CopilotDrawer />
      </Box>
    </Box>
  )
}