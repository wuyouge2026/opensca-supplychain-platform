import { useCallback, useEffect, useState } from 'react'
import { getCapabilities } from '../api/client'

/**
 * 能力中心三域数据加载（总览与三个二级页共用）。
 *
 * 60 秒自动刷新（与仪表板同参数）；capabilities 接口失败时置 null
 * （页面降级显示状态不可用，而非整体报错）。
 */
export default function useCapabilities() {
  const [caps, setCaps] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    setError('')
    try {
      const cap = await getCapabilities().catch(() => null)
      setCaps(cap)
    } catch (err) {
      setError(err.message || '加载失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
    const timer = window.setInterval(load, 60000)
    return () => window.clearInterval(timer)
  }, [load])

  return { caps, loading, error, reload: load }
}
