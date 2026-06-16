import React, { Suspense, useState, useMemo } from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import { ThemeProvider, createTheme } from '@mui/material/styles'
import CssBaseline from '@mui/material/CssBaseline'
import Layout from './components/Layout'
import Box from '@mui/material/Box'
import CircularProgress from '@mui/material/CircularProgress'
import Typography from '@mui/material/Typography'

// ===== Route-level code splitting with React.lazy =====
function lazyPage(importFn) {
  const LazyComponent = React.lazy(importFn)
  return (props) => (
    <Suspense fallback={<PageLoading />}>
      <LazyComponent {...props} />
    </Suspense>
  )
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
const ProjectDetail = lazyPage(() => import('./pages/ProjectDetail'))
const Scan = lazyPage(() => import('./pages/Scan'))
const BatchScan = lazyPage(() => import('./pages/BatchScan'))
const ScanDetail = lazyPage(() => import('./pages/ScanDetail'))
const ScanResult = lazyPage(() => import('./pages/ScanResult'))
const AssetCenter = lazyPage(() => import('./pages/AssetCenter'))
const AssetDetail = lazyPage(() => import('./pages/AssetDetail'))
const SupplierCenter = lazyPage(() => import('./pages/SupplierCenter'))
const SupplierDetail = lazyPage(() => import('./pages/SupplierDetail'))
const SBOMCenter = lazyPage(() => import('./pages/SBOMCenter'))
const SBOMDetail = lazyPage(() => import('./pages/SBOMDetail'))
const SBOMCompare = lazyPage(() => import('./pages/SBOMCompare'))
const RiskCenter = lazyPage(() => import('./pages/RiskCenter'))
const RiskDetail = lazyPage(() => import('./pages/RiskDetail'))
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
const BinaryCenter = lazyPage(() => import('./pages/BinaryCenter'))
const EnterpriseDashboard = lazyPage(() => import('./pages/EnterpriseDashboard'))

export default function App() {
  const [mode, setMode] = useState('light')
  const [isAuthenticated, setIsAuthenticated] = useState(() => !!localStorage.getItem('token'))

  function ProtectedRoute({ children }) {
    if (!isAuthenticated) {
      return <Navigate to="/login" replace />
    }
    return <>{children}</>
  }

  function LoginRoute() {
    if (isAuthenticated) {
      return <Navigate to="/" replace />
    }
    return <Login onLoginSuccess={() => setIsAuthenticated(true)} />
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
          <Route path="/" element={<ProtectedRoute><Dashboard /></ProtectedRoute>} />
          <Route path="/projects" element={<ProtectedRoute><ProjectCenter /></ProtectedRoute>} />
          <Route path="/projects/:projectId" element={<ProtectedRoute><ProjectDetail /></ProtectedRoute>} />
          <Route path="/scans" element={<ProtectedRoute><Scan /></ProtectedRoute>} />
          <Route path="/scans/batch" element={<ProtectedRoute><BatchScan /></ProtectedRoute>} />
          <Route path="/scans/:scanId" element={<ProtectedRoute><ScanDetail /></ProtectedRoute>} />
          <Route path="/scans/:scanId/result" element={<ProtectedRoute><ScanResult /></ProtectedRoute>} />
          <Route path="/assets" element={<ProtectedRoute><AssetCenter /></ProtectedRoute>} />
          <Route path="/assets/:assetId" element={<ProtectedRoute><AssetDetail /></ProtectedRoute>} />
          <Route path="/suppliers" element={<ProtectedRoute><SupplierCenter /></ProtectedRoute>} />
          <Route path="/suppliers/:supplierId" element={<ProtectedRoute><SupplierDetail /></ProtectedRoute>} />
          <Route path="/sbom" element={<ProtectedRoute><SBOMCenter /></ProtectedRoute>} />
          <Route path="/sbom/:projectName" element={<ProtectedRoute><SBOMDetail /></ProtectedRoute>} />
          <Route path="/sbom/compare/:a/:b" element={<ProtectedRoute><SBOMCompare /></ProtectedRoute>} />
          <Route path="/risks" element={<ProtectedRoute><RiskCenter /></ProtectedRoute>} />
          <Route path="/risks/:riskId" element={<ProtectedRoute><RiskDetail /></ProtectedRoute>} />
          <Route path="/reviews" element={<ProtectedRoute><ReviewCenter /></ProtectedRoute>} />
          <Route path="/reviews/:reviewId" element={<ProtectedRoute><ReviewDetail /></ProtectedRoute>} />
          <Route path="/retests" element={<ProtectedRoute><RetestCenter /></ProtectedRoute>} />
          <Route path="/retests/:retestId" element={<ProtectedRoute><RetestDetail /></ProtectedRoute>} />
          <Route path="/reports" element={<ProtectedRoute><ReportCenter /></ProtectedRoute>} />
          <Route path="/reports/:reportId/preview" element={<ProtectedRoute><ReportPreview /></ProtectedRoute>} />
          <Route path="/evidence" element={<ProtectedRoute><EvidenceCenter /></ProtectedRoute>} />
          <Route path="/compliance" element={<ProtectedRoute><ComplianceCenter /></ProtectedRoute>} />
          <Route path="/compliance/:controlId" element={<ProtectedRoute><ComplianceDetail /></ProtectedRoute>} />
          <Route path="/audit" element={<ProtectedRoute><AuditCenter /></ProtectedRoute>} />
          <Route path="/binary" element={<ProtectedRoute><BinaryCenter /></ProtectedRoute>} />
          <Route path="/enterprise" element={<ProtectedRoute><EnterpriseDashboard /></ProtectedRoute>} />
          <Route path="/settings" element={<ProtectedRoute><SystemSetting /></ProtectedRoute>} />

          {/* ===== Legacy redirects ===== */}
          <Route path="/scan" element={<ProtectedRoute><Scan /></ProtectedRoute>} />
          <Route path="/scan/batch" element={<ProtectedRoute><BatchScan /></ProtectedRoute>} />
          <Route path="/history" element={<Navigate to="/scans" replace />} />
          <Route path="/history/:scanId" element={<ProtectedRoute><ScanDetail /></ProtectedRoute>} />
          <Route path="/findings" element={<Navigate to="/risks" replace />} />
          <Route path="/findings/:cveId" element={<ProtectedRoute><RiskDetail /></ProtectedRoute>} />
          <Route path="/policy" element={<Navigate to="/compliance" replace />} />
          <Route path="/rules" element={<Navigate to="/settings" replace />} />
          <Route path="/engines" element={<Navigate to="/settings" replace />} />
          <Route path="/ai-detection" element={<Navigate to="/settings" replace />} />
          <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            </Layout>
          )}
        />
      </Routes>
    </ThemeProvider>
  )
}
