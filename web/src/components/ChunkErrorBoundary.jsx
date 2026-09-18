import React from 'react'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Typography from '@mui/material/Typography'

/** 自动刷新标记：同一标签页会话只自动刷新一次，避免服务端持续 404 时无限刷新。 */
const RELOAD_FLAG = 'opensca.chunk-reload-attempted'

/**
 * 判断是否属于「懒加载分块加载失败」。
 *
 * 触发场景：前端重新部署后旧的 hash 分块被删除，而用户浏览器里仍是旧 bundle，
 * 此时点击任意路由会请求已不存在的 /assets/xxx-<oldHash>.js，得到 404。
 * 集中在这里识别，便于自恢复与单测覆盖不同浏览器的报错文案。
 */
export function isChunkLoadError(error) {
  const message = String(error?.message || error || '')
  return /Failed to fetch dynamically imported module|Importing a module script failed|ChunkLoadError|error loading dynamically imported module/i.test(message)
}

/**
 * 懒加载路由的错误边界。
 *
 * 为什么必须有：这类"分块 404"是未捕获的渲染错误，React 会卸载整棵组件树，
 * 用户看到的是整页白屏（连侧边栏一起消失），表现为"所有功能键都点不了"。
 *
 * 策略：
 * - 首次失败：自动刷新一次，拉到最新 index.html 与新分块（部署后唯一的自恢复手段）；
 * - 已自动刷新过或非分块错误：只替换内容区，保留布局，给出可读提示与「刷新页面」按钮，
 *   不再整页白屏。
 */
export default class ChunkErrorBoundary extends React.Component {
  constructor(props) {
    super(props)
    this.state = { error: null }
    this.handleReload = this.handleReload.bind(this)
  }

  static getDerivedStateFromError(error) {
    return { error }
  }

  componentDidCatch(error) {
    if (typeof window === 'undefined') return
    if (!isChunkLoadError(error)) return
    try {
      if (window.sessionStorage.getItem(RELOAD_FLAG)) return
      window.sessionStorage.setItem(RELOAD_FLAG, '1')
    } catch {
      // 隐私模式下 sessionStorage 不可用：退化为直接展示提示，不阻断渲染
      return
    }
    window.location.reload()
  }

  handleReload() {
    if (typeof window !== 'undefined') {
      try {
        window.sessionStorage.removeItem(RELOAD_FLAG)
      } catch {
        // 同上：存储不可用时忽略
      }
      window.location.reload()
    }
  }

  render() {
    const { error } = this.state
    if (!error) return this.props.children
    const chunkError = isChunkLoadError(error)
    return (
      <Box sx={{ py: 8, px: 2, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 2, textAlign: 'center' }}>
        <Alert severity="warning" sx={{ maxWidth: 560, fontSize: 14, textAlign: 'left' }}>
          {chunkError
            ? '页面资源已更新：当前页面加载的是旧版本资源，刷新后即可正常使用。'
            : '这个页面加载失败了，可以刷新重试；若持续出现请联系管理员。'}
        </Alert>
        <Typography sx={{ fontSize: 12.5, color: 'text.secondary', maxWidth: 560, wordBreak: 'break-all' }}>
          {String(error?.message || error)}
        </Typography>
        <Button variant="contained" size="large" aria-label="chunk-reload" onClick={this.handleReload} sx={{ borderRadius: 2 }}>
          刷新页面
        </Button>
      </Box>
    )
  }
}
