/**
 * 当前用户身份的**唯一**判定入口（C5 / R24）。
 *
 * 迁移前每个页面各自 `JSON.parse(localStorage.user).role === 'admin'`，十几处必然漂移；
 * 迁移后后端 `/auth/me` 与登录响应同时下发 `roles`（数组）与 `role`（主角色，仅展示），
 * 判权只读集合，单值 `role` 只在「集合缺失」时兜底（旧后端响应 / 旧令牌 / 只 stub role 的测试）。
 *
 * 三条不能松的口径：
 * - **集合是事实源**：`roles: ['USER']` + `role: 'ADMIN'` = 非管理员。任何一个还裸判
 *   `role` 的地方都会在这里露出不一致，因此页面一律调用本模块，不再自己比较字符串。
 * - **空集合 ≠ 缺失**：`roles: []` 是「后端明确说这个人没有任何角色」，不回退单值——
 *   回退会把「无角色」误判成管理员。
 * - **大小写/空白归一**：后端下发 `ADMIN`/`USER`，历史前端数据里有 `admin`，比较前统一
 *   转大写并去空白，避免同一概念出现两种写法。
 *
 * 为什么这里不是 hook：`isAdmin` 由**登录时写下的会话缓存**（JWT 的 roles 声明）同步得出，
 * 而 `usePermissions().isAdmin` 由 `/auth/me` 异步得出——两者权威性相同（`/me` 读的就是
 * 同一个令牌），所以路由门（CustomerGate）与导航栏这类必须同步判定的位置走本模块，
 * 不必为一次判定多付一个网络往返；需要权限码的地方才用 hook。
 *
 * 注意与 `./roles.ts` 区分：那个文件是早期骨架留下的**静态**「角色 → 权限」映射表
 * （键是小写 `admin`/`auditor`/…，当前没有任何调用方）；本文件只回答「当前用户是谁」。
 */

/** 后端角色码（sys_role.code）。 */
export const ADMIN_ROLE = 'ADMIN'
export const PORTAL_ROLE = 'CUSTOMER'

function normalizeRole(value: unknown): string {
  return typeof value === 'string' ? value.trim().toUpperCase() : ''
}

/**
 * 从「当前用户」形状的对象里取角色集合。
 *
 * 输入不做任何假设：`undefined` / `null` / 非对象 / 脏 `roles` 都返回 `[]`，不抛错——
 * 它会被挂在每次渲染上，抛错等于白屏。
 *
 * @param identity 形如 `{ role?: string, roles?: string[] }` 的用户对象（`/auth/me` 或 localStorage）
 * @returns 归一后的角色码数组（去重、去空、大写）；无角色时为空数组
 */
export function rolesOf(identity: unknown): string[] {
  if (!identity || typeof identity !== 'object') return []
  const record = identity as Record<string, unknown>

  const claimed = record.roles
  if (Array.isArray(claimed)) {
    const roles: string[] = []
    for (const value of claimed) {
      const role = normalizeRole(value)
      if (role && !roles.includes(role)) roles.push(role)
    }
    return roles
  }

  // roles 缺失（或不是数组的脏数据）才回退单值；空数组在上面的分支就返回了，不会走到这里
  const legacy = normalizeRole(record.role)
  return legacy ? [legacy] : []
}

/**
 * 是否管理员：`rolesOf(identity).includes('ADMIN')`。
 *
 * 这是全前端唯一允许回答「是不是管理员」的地方——不要再出现任何
 * `role === 'ADMIN'` / `role === 'admin'` 的直接比较。
 */
export function isAdminOf(identity: unknown): boolean {
  return rolesOf(identity).includes(ADMIN_ROLE)
}

/**
 * 读登录时写入 localStorage 的会话用户（`user` 键）。
 *
 * 解析失败（历史脏数据 / 手工改坏）一律当匿名：返回 `{}`，绝不让一个坏 JSON 把整页打挂。
 * 服务端 (SSR/预渲染) 没有 localStorage 时同样返回 `{}`。
 */
export function storedIdentity(): Record<string, unknown> {
  if (typeof localStorage === 'undefined') return {}
  try {
    const raw = localStorage.getItem('user')
    if (!raw) return {}
    const parsed: unknown = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {}
    return parsed as Record<string, unknown>
  } catch {
    return {}
  }
}

/** 会话缓存里的当前用户是否管理员（同步判定，供路由门/导航栏等不能等网络的位置使用）。 */
export function isAdminFromStoredIdentity(): boolean {
  return isAdminOf(storedIdentity())
}

/**
 * 是否客户门户账号：角色集合含 CUSTOMER 且不含 ADMIN。
 *
 * 与后端 AuthInterceptor.isPortalRestricted 同口径：门户账号（即使同时挂了 USER 等业务角色）
 * 只能访问 /api/auth/** 与 /api/portal/**，因此前端也只给它门户壳；ADMIN 即使带 CUSTOMER
 * 也按管理员处理，不进门户。集合缺失时沿用 rolesOf 的旧单值 role 回退。
 */
export function isPortalOf(identity: unknown): boolean {
  const roles = rolesOf(identity)
  return roles.includes(PORTAL_ROLE) && !roles.includes(ADMIN_ROLE)
}

/** 会话缓存里的当前用户是否客户门户账号（同步判定，供路由/登录跳转使用）。 */
export function isPortalFromStoredIdentity(): boolean {
  return isPortalOf(storedIdentity())
}
