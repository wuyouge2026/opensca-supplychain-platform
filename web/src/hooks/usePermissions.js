import { useCallback, useEffect, useState } from 'react'
import { fetchCurrentUser } from '../api/client'
import { hasPermission } from '../access/permissions'

/**
 * 当前用户的动作权限集合（来自 `GET /auth/me` 的 `permissions` 数组）。
 *
 * 两条约定：
 * - **只做集合判定**：ADMIN 的「全部权限」由服务端展开成完整数组，前端不判断角色。
 * - **fail-closed**：加载中或加载失败时 `has()` 一律返回 false。宁可少显示一个按钮，
 *   也不要显示一个点了会 403 的按钮；`/me` 失败同样不能把页面拖垮。
 *
 * @returns {{ permissions: string[], loading: boolean, has: (code: string) => boolean }}
 */
export function usePermissions() {
  const [permissions, setPermissions] = useState([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let alive = true

    // fetchCurrentUser 缺失不是"可容忍的测试差异"，而是装配/mock 写错：以前靠 try/catch 把
    // 「未定义」也吃成一次失败的 Promise，结果是页面静默隐藏全部受控按钮且无任何日志。
    // 现在显式告警，让这种配置错误在控制台就能定位。
    if (typeof fetchCurrentUser !== 'function') {
      console.warn(
        '[usePermissions] fetchCurrentUser 不可用（未定义或不是函数）：所有动作权限按 fail-closed 处理，受控入口会全部隐藏',
      )
      setLoading(false)
      return () => { alive = false }
    }

    const load = async () => {
      try {
        const me = await fetchCurrentUser()
        if (alive) setPermissions(Array.isArray(me?.permissions) ? me.permissions : [])
      } catch (err) {
        // /me 失败时所有受控按钮都会消失；不记日志的话线上只剩"按钮不见了"这一现象，
        // 分不清是权限被回收、后端 500 还是网络抖动。
        console.warn('[usePermissions] 拉取当前用户权限失败，按无权限处理:', err)
        if (alive) setPermissions([])
      } finally {
        if (alive) setLoading(false)
      }
    }

    load()
    return () => { alive = false }
  }, [])

  const has = useCallback(
    (code) => !loading && hasPermission(permissions, code),
    [loading, permissions],
  )

  return { permissions, loading, has }
}
