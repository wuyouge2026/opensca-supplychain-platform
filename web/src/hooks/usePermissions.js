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

    // 用 async + try/catch 包住：即使 fetchCurrentUser 未定义（测试里部分 mock 模块）
    // 也只会得到一个失败的 Promise，而不是在 render 期间抛错把页面打挂。
    const load = async () => {
      try {
        const me = await fetchCurrentUser()
        if (alive) setPermissions(Array.isArray(me?.permissions) ? me.permissions : [])
      } catch {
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
