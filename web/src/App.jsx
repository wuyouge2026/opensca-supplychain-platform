import React, { useEffect, useMemo, useState } from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import { ThemeProvider, createTheme } from '@mui/material/styles'
import CssBaseline from '@mui/material/CssBaseline'
import Layout from './components/Layout'
import CustomerGate from './components/CustomerGate'
import { verifySession, clearAuthToken } from './api/client'
import { PageLoading } from './routes/lazyPage'
import {
  PAGE_ROUTES,
  LEGACY_PAGE_ROUTES,
  REDIRECT_ROUTES,
  FALLBACK_PATH,
} from './routes/registry'
import { isPortalFromStoredIdentity, rolesOf } from './access/identity'
import Login from './pages/Login'

/**
 * 应用外壳：认证状态、主题，以及由路由注册表生成的 <Route> 树。
 *
 * 路由不再写在这里，而是集中在 routes/registry.jsx：
 *   - PAGE_ROUTES        正式页面（含 gate 标记：是否需要先选客户）
 *   - LEGACY_PAGE_ROUTES 旧链接别名（保留兼容，不进导航）
 *   - REDIRECT_ROUTES    纯跳转
 * 新增页面只改注册表一处；导航与路由的一致性由 test/routes.registry.test.jsx 兜底。
 */
export default function App() {
  const [mode, setMode] = useState('light')
  // 鉴权状态不再只看 localStorage 里"有没有 token"：启动时向后端确认会话是否有效。
  // 本地随便写一个 token 不再能进入受保护路由（审计 P2-6）。
  const [authState, setAuthState] = useState(() =>
    localStorage.getItem('token') ? 'checking' : 'anonymous',
  )
  const isAuthenticated = authState === 'authenticated'

  useEffect(() => {
    if (authState !== 'checking') return undefined
    let cancelled = false
    verifySession()
      .then((user) => {
        if (cancelled) return
        if (user) {
          // 刷新后同步身份缓存（roles 是门户/管理员判定的唯一来源）：仅有 token 没有 user
          // 时也能正确把客户门户账号送到 /portal，而不是按"无角色"进入业务壳触发 403。
          const cached = {
            username: user.username || '',
            role: user.role || '',
            displayName: user.displayName || user.username || '',
          }
          const roles = rolesOf(user)
          if (roles.length > 0) cached.roles = roles
          try {
            localStorage.setItem('user', JSON.stringify(cached))
          } catch {
            // localStorage 不可用不影响已通过的服务端会话校验
          }
          setAuthState('authenticated')
        } else {
          clearAuthToken()
          setAuthState('anonymous')
        }
      })
      .catch(() => {
        if (cancelled) return
        clearAuthToken()
        setAuthState('anonymous')
      })
    return () => {
      cancelled = true
    }
  }, [authState])

  function ProtectedRoute({ children }) {
    if (authState === 'checking') {
      return <PageLoading />
    }
    if (!isAuthenticated) {
      return <Navigate to="/login" replace />
    }
    return <>{children}</>
  }

  // 多租户隔离强制门：独立组件 components/CustomerGate.jsx（可测试），此处引入
  // （角色分支：USER 强制先选客户；ADMIN 保留全租户总览。详见页见路由层注释）

  function LoginRoute() {
    if (isAuthenticated) {
      // 客户门户账号登录后直接进 /portal（门户有独立最小壳）
      return <Navigate to={isPortalFromStoredIdentity() ? '/portal' : '/'} replace />
    }
    return <Login onLoginSuccess={() => setAuthState('authenticated')} />
  }

  // 客户门户（CUSTOMER 且非 ADMIN）：独立最小壳，不进 Layout/CustomerGate，
  // 避免 Layout 内的客户切换器/Copilot 等组件在加载时请求业务接口（门户账号 403）。
  const portalRoute = PAGE_ROUTES.find((route) => route.path === '/portal')
  const PortalPage = portalRoute?.Component
  const shellPageRoutes = PAGE_ROUTES.filter((route) => !route.shell)
  const shellLegacyRoutes = LEGACY_PAGE_ROUTES.filter((route) => !route.shell)
  const portalUser = isPortalFromStoredIdentity()

  function PortalRoute() {
    if (authState === 'checking') {
      return <PageLoading />
    }
    if (!isAuthenticated) {
      return <Navigate to="/login" replace />
    }
    if (!isPortalFromStoredIdentity() || !PortalPage) {
      return <Navigate to="/" replace />
    }
    return <PortalPage />
  }

  // ===== Design Tokens（视觉体系移植自 CyberStrikeAI 设计，2026-12-08）=====
  // 主色/圆角/间距/深浅色全套变量见 styles/theme.css：CSS 变量驱动 body[theme-mode]，
  // 这里 createTheme 只做 MUI 侧的映射（两边共用同一组色值，改一处两边同时生效）。
  const OS = mode === 'dark'
    ? {
        accent: '#81a7ff', page: '#111620', card: '#1a212e', subtle: '#202837',
        navBg: '#161c27', text0: '#e8edf6', text1: '#bdc7d8', text2: '#929fb5',
        border: 'rgba(167,184,215,0.12)', fill0: 'rgba(167,184,215,0.045)',
        headBg: '#202837', containedText: '#111620', hoverShadow: 'rgba(129,167,255,0.2)',
      }
    : {
        accent: '#3266e3', page: '#f5f7fb', card: '#ffffff', subtle: '#f9fafe',
        navBg: '#ffffff', text0: '#192438', text1: '#465269', text2: '#737f93',
        border: 'rgba(36,55,88,0.1)', fill0: 'rgba(36,55,88,0.035)',
        headBg: '#f9fafe', containedText: '#ffffff', hoverShadow: 'rgba(50,102,227,0.2)',
      };

  const theme = useMemo(() => createTheme({
    palette: {
      mode,
      primary: {
        main: OS.accent,
        light: mode === 'dark' ? '#a0bdff' : '#edf2ff',
        dark: mode === 'dark' ? '#b9ceff' : '#2049ae',
      },
      success: { main: '#52C41A' },
      warning: { main: '#FA8C16' },
      error: { main: '#F5222D' },
      info: { main: '#13C2C2' },
      background: { default: OS.page, paper: OS.card },
      text: { primary: OS.text0, secondary: OS.text1 },
      divider: OS.border,
    },
    typography: {
      fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif',
      h1: { fontSize: 32, fontWeight: 700, lineHeight: 1.4 },
      h2: { fontSize: 28, fontWeight: 600, lineHeight: 1.4 },
      h3: { fontSize: 24, fontWeight: 600, lineHeight: 1.4 },
      h4: { fontSize: 20, fontWeight: 600, lineHeight: 1.4 },
      body1: { fontSize: 14, fontWeight: 400, lineHeight: 1.6 },
      body2: { fontSize: 14, fontWeight: 500, lineHeight: 1.5 },
      caption: { fontSize: 12, fontWeight: 400, lineHeight: 1.4 },
    },
    shape: {
      // 参考设计用 12px 大圆角卡片；MUI 的 shape.roundedRadius 驱动 Card/Paper/Chip 等
      borderRadius: 12,
    },
    components: {
      MuiCssBaseline: {
        styleOverrides: {
          body: {
            fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif',
            backgroundColor: OS.page,
            // 与 CSS 变量层同步：非 MUI 的原生元素也消费同一套 token
            '--os-accent': OS.accent,
            '--os-border': OS.border,
          },
        },
      },
      MuiCard: {
        styleOverrides: {
          root: {
            boxShadow: 'var(--os-shadow-card)',
            borderRadius: 12,
            border: `1px solid ${OS.border}`,
            backgroundImage: 'none',
          },
        },
      },
      MuiPaper: {
        styleOverrides: {
          root: { backgroundImage: 'none' },
        },
      },
      MuiButton: {
        styleOverrides: {
          root: {
            textTransform: 'none',
            fontWeight: 500,
            borderRadius: 8,
          },
          contained: {
            boxShadow: 'none',
            '&:hover': { boxShadow: `0 2px 6px ${OS.hoverShadow}` },
          },
        },
      },
      MuiTableHead: {
        styleOverrides: {
          root: {
            '& .MuiTableCell-head': {
              fontWeight: 600,
              fontSize: 13,
              color: OS.text2,
              backgroundColor: OS.headBg,
            },
          },
        },
      },
      MuiChip: {
        styleOverrides: {
          root: { fontWeight: 500 },
          sizeSmall: { fontSize: 11, height: 22 },
        },
      },
      MuiTableCell: {
        styleOverrides: {
          root: { fontSize: 13, padding: '10px 16px' },
        },
      },
      MuiListItemButton: {
        styleOverrides: {
          root: {
            borderRadius: 8,
            '&.Mui-selected': {
              backgroundColor: OS.fill0,
              color: OS.accent,
              '& .MuiListItemIcon-root': { color: OS.accent },
            },
          },
        },
      },
      MuiDrawer: {
        styleOverrides: {
          paper: {
            backgroundColor: OS.navBg,
            borderRight: `1px solid ${OS.border}`,
          },
        },
      },
      MuiAppBar: {
        styleOverrides: {
          root: {
            backgroundColor: OS.navBg,
            borderBottom: `1px solid ${OS.border}`,
            boxShadow: 'none',
          },
        },
      },
      MuiLinearProgress: {
        styleOverrides: {
          root: { borderRadius: 3, backgroundColor: OS.fill0 },
        },
      },
    },
  }), [mode])

  const toggleTheme = () => setMode(prev => prev === 'light' ? 'dark' : 'light')

  // 由注册表生成页面路由：gate==='customer' 的页面先过多租户强制门（CustomerGate），
  // 只要求登录的页面（客户中心、修改密码等）不再被客户选择挡住；
  // protect===false 的纯跳转保持"不要求登录"（与改造前一致）。
  const renderPageRoute = ({ path, Component, gate, protect = true }) => {
    const page = gate === 'customer'
      ? <CustomerGate><Component /></CustomerGate>
      : <Component />
    return (
      <Route
        key={path}
        path={path}
        element={protect ? <ProtectedRoute>{page}</ProtectedRoute> : page}
      />
    )
  }

  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <Routes>
        {/* ===== Login（未登录可访问） ===== */}
        <Route path="/login" element={<LoginRoute />} />

        {/* ===== 客户门户（独立最小壳，不经过 Layout） ===== */}
        <Route path="/portal" element={<PortalRoute />} />

        <Route
          path="/*"
          element={authState === 'checking' ? (
            // 会话校验期间不渲染 Layout：否则 Layout 内的客户切换器会先请求 /customers，
            // 客户门户账号在刷新后（仅存 token、尚无 user 缓存）会先触发一次 403 业务请求。
            <PageLoading />
          ) : portalUser ? (
            // 门户账号访问任何业务路径都回门户，不渲染 Layout（避免触发业务接口 403）
            <ProtectedRoute>
              <Navigate to="/portal" replace />
            </ProtectedRoute>
          ) : (
            <Layout mode={mode} onToggleTheme={toggleTheme}>
              <Routes>
                {shellPageRoutes.map(renderPageRoute)}
                {shellLegacyRoutes.map(renderPageRoute)}
                {REDIRECT_ROUTES.map(({ path, to }) => (
                  <Route key={path} path={path} element={<Navigate to={to} replace />} />
                ))}
                <Route path="*" element={<Navigate to={FALLBACK_PATH} replace />} />
              </Routes>
            </Layout>
          )}
        />
      </Routes>
    </ThemeProvider>
  )
}
