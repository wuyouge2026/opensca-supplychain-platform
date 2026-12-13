export enum Permission {
  PROJECT_VIEW = "project:view",
  PROJECT_EDIT = "project:edit",
  PROJECT_DELETE = "project:delete",
  SCAN_CREATE = "scan:create",
  SCAN_VIEW = "scan:view",
  SCAN_CANCEL = "scan:cancel",
  FINDING_VIEW = "finding:view",
  FINDING_REVIEW = "finding:review",
  FINDING_RETEST = "finding:retest",
  FINDING_ACCEPT = "finding:accept",
  // AI 修复建议草稿：与后端 seed（V23）的 remediation:draft 逐字一致
  REMEDIATION_DRAFT = "remediation:draft",
  REPORT_EXPORT = "report:export",
  REPORT_VIEW = "report:view",
  ASSET_VIEW = "asset:view",
  ASSET_EDIT = "asset:edit",
  SBOM_VIEW = "sbom:view",
  SBOM_UPLOAD = "sbom:upload",
  SUPPLIER_VIEW = "supplier:view",
  COMPLIANCE_VIEW = "compliance:view",
  AUDIT_VIEW = "audit:view",
  USER_MANAGE = "user:manage",
  SYSTEM_ADMIN = "system:admin",
}

/**
 * 判定权限码是否在已授予集合中（纯函数，页面与 hook 共用）。
 *
 * fail-closed：`granted` 为 undefined / null / 非数组（`/auth/me` 尚未返回或请求失败）
 * 时一律返回 false——宁可少显示一个按钮，也不要显示一个点了会 403 的按钮。
 *
 * 注意这里只做集合成员判定：ADMIN 的「全部权限」是服务端 `/me` 展开后的数组，
 * 前端不存在「判断是不是管理员」这条路径。
 *
 * @param granted 服务端 `/auth/me` 返回的权限码数组
 * @param code    要判定的权限码
 * @returns 在集合内返回 true，否则 false；任何输入都不抛错
 */
export function hasPermission(
  granted: readonly string[] | null | undefined,
  code: string,
): boolean {
  if (!Array.isArray(granted)) return false
  if (typeof code !== 'string' || code === '') return false
  return granted.includes(code)
}
