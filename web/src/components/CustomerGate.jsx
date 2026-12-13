import { Navigate } from 'react-router-dom'
import { isAdminFromStoredIdentity } from '../access/identity'

/**
 * 多客户隔离强制门（2026-11-04）：
 *
 * 认证通过后，业务用户（USER）必须先选定客户才能进入业务页面——
 * "登录 → 选客户 → 工作台"三段式，客户选择不混入登录页（认证边界与业务维度分离）。
 *
 * 角色分支：
 * - USER（含未知/空角色，按最小权限）：无 activeCustomerId → 重定向 /select-customer；
 * - ADMIN：保留"全部客户"总览视角（审计/数据治理需要全租户视野），不强制。
 *
 * C5 / R24：这里保护的是**客户范围**（是否允许不选客户就看全租户），判定依据是角色
 * **集合**里的 ADMIN（`isAdminFromStoredIdentity`），不是单值 role。集合缺失时才回退
 * 单值（旧后端/旧缓存）。路由门必须同步出结论，因此读登录时写下的身份缓存，
 * 不走 usePermissions——否则要么管理员在 /me 回来前被踢到选客户页，要么每页多一次往返。
 *
 * 豁免页（客户档案管理 /select-customer / 改密码）在路由层不包此门。
 */
export default function CustomerGate({ children }) {
  const hasCustomer = Boolean(window.localStorage.getItem('activeCustomerId'))
  if (!isAdminFromStoredIdentity() && !hasCustomer) {
    return <Navigate to="/select-customer" replace />
  }
  return <>{children}</>
}
