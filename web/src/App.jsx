import React, { Suspense, useEffect, useMemo, useState } from 'react'
import { Routes, Route, Navigate, useParams } from 'react-router-dom'
import { ThemeProvider, createTheme } from '@mui/material/styles'
import CssBaseline from '@mui/material/CssBaseline'
import Layout from './components/Layout'
import CustomerGate from './components/CustomerGate'
import ChunkErrorBoundary from './components/ChunkErrorBoundary'
import Box from '@mui/material/Box'
import CircularProgress from '@mui/material/CircularProgress'
import Typography from '@mui/material/Typography'
import { verifySession, clearAuthToken } from './api/client'

// ===== Route-level code splitting with React.lazy =====
function lazyPage(importFn) {
  const LazyComponent = React.lazy(importFn)
  // 分块加载失败（部署后旧 hash 分块已被删除）不能只靠 Suspense：未捕获的渲染错误会让
  // React 卸载整棵树，用户看到的是“点任何功能键都白屏”。这里由错误边界兜住并自恢复。
  function LazyPage(props) {
    return (
      <ChunkErrorBoundary>
        <Suspense fallback={<PageLoading />}>
          <LazyComponent {...props} />
        </Suspense>
      </ChunkErrorBoundary>
    )
  }
  // 具名组件（而不是返回匿名箭头函数）：DevTools/错误边界里能看出是哪个页面的包装
  return LazyPage
}

function PageLoading() {
  return (
    <Box sx={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '60vh', flexDirection: 'column', gap: 2 }}>
      <CircularProgress size={40} />
      <Typography variant="body2" color="text.secondary">加载中...</Typography>
    </Box>
  )
}

// ===== Eager-loaded (critical path) =====
import Login from './pages/Login'
import Dashboard from './pages/Dashboard'

// ===== Lazy-loaded routes =====
const ProjectCenter = lazyPage(() => import('./pages/ProjectCenter'))
const ChangePassword = lazyPage(() => import('./pages/ChangePassword'))
const CustomerCenter = lazyPage(() => import('./pages/CustomerCenter'))
const CustomerDetail = lazyPage(() => import('./pages/CustomerDetail'))
const SelectCustomer = lazyPage(() => import('./pages/SelectCustomer'))
const ProjectDetail = lazyPage(() => import('./pages/ProjectDetail'))
const Scan = lazyPage(() => import('./pages/Scan'))
const BatchScan = lazyPage(() => import('./pages/BatchScan'))
const ScanDetail = lazyPage(() => import('./pages/ScanDetail'))
const ScanResult = lazyPage(() => import('./pages/ScanResult'))
// 扫描历史（真实任务列表）：/scans 是新建扫描表单，历史另开一路由
const ScanHistory = lazyPage(() => import('./pages/History'))
const AssetCenter = lazyPage(() => import('./pages/AssetCenter'))
const AssetDetail = lazyPage(() => import('./pages/AssetDetail'))
const SupplierCenter = lazyPage(() => import('./pages/SupplierCenter'))
const SupplierDetail = lazyPage(() => import('./pages/SupplierDetail'))
const SBOMCenter = lazyPage(() => import('./pages/SBOMCenter'))
const SBOMDetail = lazyPage(() => import('./pages/SBOMDetail'))
const SBOMCompare = lazyPage(() => import('./pages/SBOMCompare'))
const RiskCenter = lazyPage(() => import('./pages/RiskCenter'))
const RiskDetail = lazyPage(() => import('./pages/RiskDetail'))
const ChecklistTemplateCenter = lazyPage(() => import('./pages/ChecklistTemplateCenter'))
const AssessmentCenter = lazyPage(() => import('./pages/AssessmentCenter'))
const AssessmentDetail = lazyPage(() => import('./pages/AssessmentDetail'))
const SupplyChainGraph = lazyPage(() => import('./pages/SupplyChainGraph'))
const LicensePolicy = lazyPage(() => import('./pages/LicensePolicy'))
const ReviewCenter = lazyPage(() => import('./pages/ReviewCenter'))
const ReviewDetail = lazyPage(() => import('./pages/ReviewDetail'))
const RetestCenter = lazyPage(() => import('./pages/RetestCenter'))
const RetestDetail = lazyPage(() => import('./pages/RetestDetail'))
const ReportCenter = lazyPage(() => import('./pages/ReportCenter'))
const ReportPreview = lazyPage(() => import('./pages/ReportPreview'))
const EvidenceCenter = lazyPage(() => import('./pages/EvidenceCenter'))
const ComplianceCenter = lazyPage(() => import('./pages/ComplianceCenter'))
const ComplianceDetail = lazyPage(() => import('./pages/ComplianceDetail'))
const AuditCenter = lazyPage(() => import('./pages/AuditCenter'))
const SystemSetting = lazyPage(() => import('./pages/SystemSetting'))
const AiDetection = lazyPage(() => import('./pages/AiDetection'))
const BinaryCenter = lazyPage(() => import('./pages/BinaryCenter'))
// 企业仪表盘已并入仪表板（2026-11-04 合并方案 A）：/enterprise 重定向到 /
const RemediationDrafts = lazyPage(() => import('./pages/RemediationDrafts'))
const ToolInventory = lazyPage(() => import('./pages/ToolInventory'))
const ToolDetail = lazyPage(() => import('./pages/ToolDetail'))

/** 旧链接兼容：/supply-tools/<key> 已并入 /tools/<key>（单工具页不再分两处） */
function LegacyToolRedirect() {
  const { toolKey } = useParams()
  return <Navigate to={`/tools/${toolKey}`} replace />
}

export default function App() {
  const [mode, setMode] = useState('light')
  // 鉴权状态不再只看 localStorage 里“有没有 token”：启动时向后端确认会话是否有效。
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

  // 多客户隔离强制门：独立组件 components/CustomerGate.jsx（可测试），此处引入
  // （角色分支：USER 强制先选客户；ADMIN 保留全租户总览。豁免页见路由层注释）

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

  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <Routes>
        {/* ===== Login (no auth) ===== */}
        <Route path="/login" element={<LoginRoute />} />

        <Route
          path="/*"
          element={(
            <Layout mode={mode} onToggleTheme={toggleTheme}>
              <Routes>
                {/* ===== Protected Routes ===== */}
          <Route path="/" element={<ProtectedRoute><CustomerGate><Dashboard /></CustomerGate></ProtectedRoute>} />
          <Route path="/projects" element={<ProtectedRoute><CustomerGate><ProjectCenter /></CustomerGate></ProtectedRoute>} />
<Route path="/customers" element={<ProtectedRoute><CustomerCenter /></ProtectedRoute>} />
<Route path="/select-customer" element={<ProtectedRoute><SelectCustomer /></ProtectedRoute>} />
<Route path="/customers/:customerId" element={<ProtectedRoute><CustomerDetail /></ProtectedRoute>} />
          <Route path="/projects/:projectId" element={<ProtectedRoute><CustomerGate><ProjectDetail /></CustomerGate></ProtectedRoute>} />
    <Route path="/change-password" element={<ProtectedRoute><ChangePassword /></ProtectedRoute>} />
          <Route path="/checklist" element={<ProtectedRoute><CustomerGate><ChecklistTemplateCenter /></CustomerGate></ProtectedRoute>} />
          <Route path="/checklist/assessments" element={<ProtectedRoute><CustomerGate><AssessmentCenter /></CustomerGate></ProtectedRoute>} />
          <Route path="/checklist/assessments/:assessmentId" element={<ProtectedRoute><CustomerGate><AssessmentDetail /></CustomerGate></ProtectedRoute>} />
          <Route path="/scans" element={<ProtectedRoute><CustomerGate><Scan /></CustomerGate></ProtectedRoute>} />
          <Route path="/scans/batch" element={<ProtectedRoute><CustomerGate><BatchScan /></CustomerGate></ProtectedRoute>} />
          <Route path="/scans/history" element={<ProtectedRoute><CustomerGate><ScanHistory /></CustomerGate></ProtectedRoute>} />
          <Route path="/scans/:scanId" element={<ProtectedRoute><CustomerGate><ScanDetail /></CustomerGate></ProtectedRoute>} />
          <Route path="/scans/:scanId/result" element={<ProtectedRoute><CustomerGate><ScanResult /></CustomerGate></ProtectedRoute>} />
          <Route path="/assets" element={<ProtectedRoute><CustomerGate><AssetCenter /></CustomerGate></ProtectedRoute>} />
          <Route path="/assets/:assetId" element={<ProtectedRoute><CustomerGate><AssetDetail /></CustomerGate></ProtectedRoute>} />
          <Route path="/suppliers" element={<ProtectedRoute><CustomerGate><SupplierCenter /></CustomerGate></ProtectedRoute>} />
          <Route path="/suppliers/:supplierId" element={<ProtectedRoute><CustomerGate><SupplierDetail /></CustomerGate></ProtectedRoute>} />
          <Route path="/sbom" element={<ProtectedRoute><CustomerGate><SBOMCenter /></CustomerGate></ProtectedRoute>} />
          <Route path="/sbom/:projectName" element={<ProtectedRoute><CustomerGate><SBOMDetail /></CustomerGate></ProtectedRoute>} />
          <Route path="/sbom/compare/:a/:b" element={<ProtectedRoute><CustomerGate><SBOMCompare /></CustomerGate></ProtectedRoute>} />
          <Route path="/risks" element={<ProtectedRoute><CustomerGate><RiskCenter /></CustomerGate></ProtectedRoute>} />
          <Route path="/risks/:riskId" element={<ProtectedRoute><CustomerGate><RiskDetail /></CustomerGate></ProtectedRoute>} />
          <Route path="/topology" element={<ProtectedRoute><CustomerGate><SupplyChainGraph /></CustomerGate></ProtectedRoute>} />
          <Route path="/license-policy" element={<ProtectedRoute><CustomerGate><LicensePolicy /></CustomerGate></ProtectedRoute>} />
          <Route path="/reviews" element={<ProtectedRoute><CustomerGate><ReviewCenter /></CustomerGate></ProtectedRoute>} />
          <Route path="/remediation-drafts" element={<ProtectedRoute><CustomerGate><RemediationDrafts /></CustomerGate></ProtectedRoute>} />
          <Route path="/reviews/:reviewId" element={<ProtectedRoute><CustomerGate><ReviewDetail /></CustomerGate></ProtectedRoute>} />
          <Route path="/retests" element={<ProtectedRoute><CustomerGate><RetestCenter /></CustomerGate></ProtectedRoute>} />
          <Route path="/retests/:retestId" element={<ProtectedRoute><CustomerGate><RetestDetail /></CustomerGate></ProtectedRoute>} />
          <Route path="/reports" element={<ProtectedRoute><CustomerGate><ReportCenter /></CustomerGate></ProtectedRoute>} />
          <Route path="/reports/:reportId/preview" element={<ProtectedRoute><CustomerGate><ReportPreview /></CustomerGate></ProtectedRoute>} />
          <Route path="/evidence" element={<ProtectedRoute><CustomerGate><EvidenceCenter /></CustomerGate></ProtectedRoute>} />
          <Route path="/compliance" element={<ProtectedRoute><CustomerGate><ComplianceCenter /></CustomerGate></ProtectedRoute>} />
          <Route path="/compliance/:controlId" element={<ProtectedRoute><CustomerGate><ComplianceDetail /></CustomerGate></ProtectedRoute>} />
          <Route path="/audit" element={<ProtectedRoute><CustomerGate><AuditCenter /></CustomerGate></ProtectedRoute>} />
          <Route path="/binary" element={<ProtectedRoute><CustomerGate><BinaryCenter /></CustomerGate></ProtectedRoute>} />
          <Route path="/enterprise" element={<Navigate to="/" replace />} />
          <Route path="/supply-tools" element={<Navigate to="/tools" replace />} />
          <Route path="/supply-tools/:toolKey" element={<LegacyToolRedirect />} />
          <Route path="/tools" element={<ProtectedRoute><CustomerGate><ToolInventory /></CustomerGate></ProtectedRoute>} />
          <Route path="/tools/:toolKey" element={<ProtectedRoute><CustomerGate><ToolDetail /></CustomerGate></ProtectedRoute>} />
          <Route path="/settings" element={<ProtectedRoute><CustomerGate><SystemSetting /></CustomerGate></ProtectedRoute>} />

          {/* ===== Legacy redirects ===== */}
          <Route path="/scan" element={<ProtectedRoute><CustomerGate><Scan /></CustomerGate></ProtectedRoute>} />
          <Route path="/scan/batch" element={<ProtectedRoute><CustomerGate><BatchScan /></CustomerGate></ProtectedRoute>} />
          <Route path="/history" element={<Navigate to="/scans/history" replace />} />
          <Route path="/history/:scanId" element={<ProtectedRoute><CustomerGate><ScanDetail /></CustomerGate></ProtectedRoute>} />
          <Route path="/findings" element={<Navigate to="/risks" replace />} />
          <Route path="/findings/:cveId" element={<ProtectedRoute><CustomerGate><RiskDetail /></CustomerGate></ProtectedRoute>} />
          <Route path="/policy" element={<Navigate to="/compliance" replace />} />
          <Route path="/rules" element={<Navigate to="/settings" replace />} />
          <Route path="/engines" element={<Navigate to="/tools" replace />} />
          {/* AI 大模型配置已独立成一个功能（功能栏「AI 能力」分组），旧链接保留兼容 */}
          <Route path="/ai-detection" element={<Navigate to="/ai-config" replace />} />
          <Route path="/ai-config" element={<ProtectedRoute><CustomerGate><AiDetection /></CustomerGate></ProtectedRoute>} />
          <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            </Layout>
          )}
        />
      </Routes>
    </ThemeProvider>
  )
}