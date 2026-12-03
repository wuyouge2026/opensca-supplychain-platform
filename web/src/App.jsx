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
      return <Navigate to="/" replace />
    }
    return <Login onLoginSuccess={() => setAuthState('authenticated')} />
  }

  // ===== Figma Design System Colors =====
  const theme = useMemo(() => createTheme({
    palette: {
      mode,
      primary: { main: '#1677FF' },
      success: { main: '#52C41A' },
      warning: { main: '#FA8C16' },
      error: { main: '#F5222D' },
      info: { main: '#13C2C2' },
      ...(mode === 'dark' ? {
        background: { default: '#0f172a', paper: '#1e293b' },
        text: { primary: '#e2e8f0', secondary: '#94a3b8' },
      } : {
        background: { default: '#f5f7fa', paper: '#ffffff' },
        text: { primary: '#1f2937', secondary: '#6b7280' },
      }),
    },
    typography: {
      fontFamily: '"Noto Sans SC", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
      h1: { fontSize: 32, fontWeight: 700, lineHeight: 1.4 },
      h2: { fontSize: 28, fontWeight: 600, lineHeight: 1.4 },
      h3: { fontSize: 24, fontWeight: 600, lineHeight: 1.4 },
      h4: { fontSize: 20, fontWeight: 600, lineHeight: 1.4 },
      body1: { fontSize: 14, fontWeight: 400, lineHeight: 1.6 },
      body2: { fontSize: 14, fontWeight: 500, lineHeight: 1.5 },
      caption: { fontSize: 12, fontWeight: 400, lineHeight: 1.4 },
    },
    shape: {
      borderRadius: 8,
    },
    components: {
      MuiCssBaseline: {
        styleOverrides: {
          body: {
            fontFamily: '"Noto Sans SC", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
            backgroundColor: mode === 'dark' ? '#0f172a' : '#f5f7fa',
          },
        },
      },
      MuiCard: {
        styleOverrides: {
          root: {
            boxShadow: '0 1px 2px rgba(0,0,0,0.06), 0 1px 3px rgba(0,0,0,0.04)',
            borderRadius: 8,
            border: mode === 'dark' ? '1px solid rgba(255,255,255,0.06)' : '1px solid rgba(0,0,0,0.04)',
          },
        },
      },
      MuiButton: {
        styleOverrides: {
          root: {
            textTransform: 'none',
            fontWeight: 500,
            borderRadius: 6,
          },
          contained: {
            boxShadow: 'none',
            '&:hover': { boxShadow: '0 2px 4px rgba(22,119,255,0.2)' },
          },
        },
      },
      MuiTableHead: {
        styleOverrides: {
          root: {
            '& .MuiTableCell-head': {
              fontWeight: 600,
              fontSize: 13,
              color: mode === 'dark' ? '#94a3b8' : '#6b7280',
              backgroundColor: mode === 'dark' ? '#1e293b' : '#f9fafb',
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

        <Route
          path="/*"
          element={(
            <Layout mode={mode} onToggleTheme={toggleTheme}>
              <Routes>
                {PAGE_ROUTES.map(renderPageRoute)}
                {LEGACY_PAGE_ROUTES.map(renderPageRoute)}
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
