import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      // SpringBoot 业务中台 (auth, findings, scans, reports, projects, etc.)
      '/api': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
      // Python 扫描器内部接口
      '/api/internal': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      }
    }
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          // Core React framework
          'vendor-react': ['react', 'react-dom', 'react-router-dom'],
          // MUI ecosystem
          'vendor-mui': [
            '@mui/material',
            '@mui/icons-material',
            '@mui/lab',
            '@emotion/react',
            '@emotion/styled',
          ],
          // ECharts visualization (large, but loaded only on Dashboard page)
          'vendor-echarts': ['echarts', 'echarts-for-react'],
          // HTTP & data
          'vendor-data': ['axios', '@tanstack/react-query'],
        },
      },
    },
    // Enable chunk size warnings (ECharts is large by nature)
    chunkSizeWarningLimit: 700,
    // Minify for production
    minify: 'esbuild',
  },
})
