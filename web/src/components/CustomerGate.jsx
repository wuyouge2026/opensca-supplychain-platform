import { Navigate } from 'react-router-dom'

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
 * 豁免页（客户档案管理 /select-customer / 改密码）在路由层不包此门。
 */
export default function CustomerGate({ children }) {
  const role = (() => {
    try {
      return String(JSON.parse(localStorage.getItem('user') || '{}').role || '').toLowerCase()
    } catch {
      return ''
    }
  })()
  const hasCustomer = Boolean(window.localStorage.getItem('activeCustomerId'))
  if (role !== 'admin' && !hasCustomer) {
    return <Navigate to="/select-customer" replace />
  }
  return <>{children}</>
}
