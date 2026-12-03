import React, { Suspense } from 'react'
import Box from '@mui/material/Box'
import CircularProgress from '@mui/material/CircularProgress'
import Typography from '@mui/material/Typography'
import ChunkErrorBoundary from '../components/ChunkErrorBoundary'

/**
 * 路由级懒加载包装（从 App.jsx 抽出，供路由注册表复用）。
 *
 * 为什么分块加载失败不能只靠 Suspense 兜：部署后旧 hash 分块被删，未捕获的
 * 渲染错误会卸载整棵树，用户看到的是"点任何功能键都白屏"。这里由错误边界
 * 兜住并自恢复。
 */

export function PageLoading() {
  return (
    <Box sx={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '60vh', flexDirection: 'column', gap: 2 }}>
      <CircularProgress size={40} />
      <Typography variant="body2" color="text.secondary">加载中...</Typography>
    </Box>
  )
}

export function lazyPage(importFn) {
  const LazyComponent = React.lazy(importFn)
  // 具名组件（而不是返回匿名箭头函数）：DevTools / 错误边界里能看出是哪个页面的包装
  function LazyPage(props) {
    return (
      <ChunkErrorBoundary>
        <Suspense fallback={<PageLoading />}>
          <LazyComponent {...props} />
        </Suspense>
      </ChunkErrorBoundary>
    )
  }
  return LazyPage
}
