import { useCallback, useEffect, useState } from 'react'
import { fetchCurrentUser } from '../api/client'
import { hasPermission } from '../access/permissions'
import { ADMIN_ROLE, rolesOf, storedIdentity } from '../access/identity'

/**
 * 当前用户的**身份**（`roles` / `isAdmin`）与**动作权限集合**
 * （`GET /auth/me` 的 `permissions` 数组）。
 *
 * 口径（C5 / R24）：
 * - **角色判定只读集合**：`isAdmin = roles.includes('ADMIN')`，单值 `role` 仅在 `roles`
 *   缺失时兜底（旧后端响应）。移民主角色 `role` 已降级为展示字段，不参与任何判定。
 * - **身份可同步得到**：`roles` 先用登录时写下的会话缓存（JWT 的 roles 声明）初始化，
 *   `/me` 回来后以服务端为准。这样导航栏不会先闪一下再出现管理入口——
 *   权威性没有损失：`/me` 读的就是同一个令牌。
 * - **动作权限 fail-closed**：加载中或加载失败时 `has()` 一律返回 false。宁可少显示一个
 *   按钮，也不要显示一个点了会 403 的按钮；`/me` 失败同样不能把页面拖垮。
 *
 * @returns {{
 *   permissions: string[],
 *   roles: string[],
 *   isAdmin: boolean,
 *   loading: boolean,
 *   has: (code: string) => boolean,
 * }}
 */
export function usePermissions() {
  const [permissions, setPermissions] = useState([])
  // 登录时写入的 roles 声明：同步可得，避免「先按无角色渲染、再跳成管理员」的闪烁
  const [roles, setRoles] = useState(() => rolesOf(storedIdentity()))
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
        if (alive) {
          setPermissions(Array.isArray(me?.permissions) ? me.permissions : [])
          // 服务端是身份的事实源：集合覆盖缓存（角色被回收后不需要重新登录才能看到变化）
          setRoles(rolesOf(me))
        }
      } catch (err) {
        // /me 失败时所有受控按钮都会消失；不记日志的话线上只剩"按钮不见了"这一现象，
        // 分不清是权限被回收、后端 500 还是网络抖动。
        console.warn('[usePermissions] 拉取当前用户权限失败，按无权限处理:', err)
        // 动作权限清空（fail-closed），但身份保留缓存：一次网络抖动不该把管理员踢出管理菜单，
        // 也不该让普通用户因为一个失败请求看起来像管理员——缓存本来就是登录时服务端给的。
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

  return {
    permissions,
    roles,
    isAdmin: roles.includes(ADMIN_ROLE),
    loading,
    has,
  }
}
