import React from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import { ThemeProvider, createTheme } from '@mui/material/styles'
import CssBaseline from '@mui/material/CssBaseline'
import Layout from './components/Layout'
import Dashboard from './pages/Dashboard'
import Scan from './pages/Scan'
import BatchScan from './pages/BatchScan'
import History from './pages/History'
import ScanReport from './pages/ScanReport'
import Rules from './pages/Rules'
import CustomRuleEditor from './pages/CustomRuleEditor'
import Engines from './pages/Engines'
import AiDetection from './pages/AiDetection'
import Settings from './pages/Settings'

const theme = createTheme({
  palette: {
    primary: { main: '#2563eb' },
    success: { main: '#16a34a' },
    warning: { main: '#f97316' },
    error: { main: '#dc2626' },
  },
  typography: {
    fontFamily: '"Noto Sans SC", sans-serif',
  },
  shape: {
    borderRadius: 8,
  },
  components: {
    MuiCssBaseline: {
      styleOverrides: {
        body: {
          fontFamily: '"Noto Sans SC", sans-serif',
          backgroundColor: '#f8fafc',
        },
      },
    },
    MuiCard: {
      styleOverrides: {
        root: {
          boxShadow: '0 1px 3px rgba(0,0,0,0.08), 0 1px 2px rgba(0,0,0,0.06)',
        },
      },
    },
    MuiButton: {
      styleOverrides: {
        root: {
          textTransform: 'none',
          fontWeight: 500,
        },
      },
    },
  },
})

export default function App() {
  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <Layout>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/scan" element={<Scan />} />
          <Route path="/scan/batch" element={<BatchScan />} />
          <Route path="/history" element={<History />} />
          <Route path="/history/:scanId" element={<ScanReport />} />
          <Route path="/rules" element={<Rules />} />
          <Route path="/rules/custom/new" element={<CustomRuleEditor />} />
          <Route path="/rules/custom/:ruleId" element={<CustomRuleEditor />} />
          <Route path="/engines" element={<Engines />} />
          <Route path="/ai-detection" element={<AiDetection />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Layout>
    </ThemeProvider>
  )
}
