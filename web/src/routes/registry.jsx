import { Navigate, useParams } from 'react-router-dom'
import { lazyPage } from './lazyPage'

/**
 * 前端路由注册表 —— 页面路由的唯一真相源。
 *
 * 为什么要有这张表（借鉴 registry 驱动的页面组织方式）：
 *   改造前路由散落在 App.jsx 的 60 多行 JSX 里，而左侧导航在 Layout.jsx 里
 *   另有一份手写清单。新增一个页面要同时改两处，漏改就出现"导航点进去 404"
 *   或"页面能访问但菜单里没有"。把路径、组件、多租户门禁收敛到一张表后，
 *   路由由表生成，导航路径再由测试反向校验（见 test/routes.registry.test.jsx），
 *   两边不会再各自漂移。
 *
 * 字段约定：
 *   path       —— 路由路径（react-router v6 语法）
 *   Component  —— 页面组件（懒加载包装后的），或一个只做跳转的小组件
 *   gate       —— 'customer' 表示需要先选客户才能看（CustomerGate 包裹）；
 *                 'none' 表示只要求登录
 *   legacy     —— true 表示旧链接别名，保留兼容但不进导航
 */

// ===== Eager（关键路径，首屏就要） =====
import Dashboard from '../pages/Dashboard'

// ===== Lazy 页面 =====
const ProjectCenter = lazyPage(() => import('../pages/ProjectCenter'))
const ChangePassword = lazyPage(() => import('../pages/ChangePassword'))
const CustomerCenter = lazyPage(() => import('../pages/CustomerCenter'))
const CustomerDetail = lazyPage(() => import('../pages/CustomerDetail'))
const SelectCustomer = lazyPage(() => import('../pages/SelectCustomer'))
const ProjectDetail = lazyPage(() => import('../pages/ProjectDetail'))
// 扫描中心：单项目扫描 / 扫描历史合并为一个带 Tab 的页面（2026-12-14；
// 批量扫描假页面 2026-12-15 删除，老路径 /scans/batch 见下方 REDIRECT_ROUTES）
const ScanCenter = lazyPage(() => import('../pages/ScanCenter'))
const ScanDetail = lazyPage(() => import('../pages/ScanDetail'))
const ScanResult = lazyPage(() => import('../pages/ScanResult'))
const AssetCenter = lazyPage(() => import('../pages/AssetCenter'))
const AssetDetail = lazyPage(() => import('../pages/AssetDetail'))
const SupplierCenter = lazyPage(() => import('../pages/SupplierCenter'))
const SupplierDetail = lazyPage(() => import('../pages/SupplierDetail'))
const SBOMCenter = lazyPage(() => import('../pages/SBOMCenter'))
const SBOMDetail = lazyPage(() => import('../pages/SBOMDetail'))
const SBOMCompare = lazyPage(() => import('../pages/SBOMCompare'))
const RiskCenter = lazyPage(() => import('../pages/RiskCenter'))
const RiskDetail = lazyPage(() => import('../pages/RiskDetail'))
const ChecklistTemplateCenter = lazyPage(() => import('../pages/ChecklistTemplateCenter'))
const AssessmentCenter = lazyPage(() => import('../pages/AssessmentCenter'))
const AssessmentDetail = lazyPage(() => import('../pages/AssessmentDetail'))
const SupplyChainGraph = lazyPage(() => import('../pages/SupplyChainGraph'))
const LicensePolicy = lazyPage(() => import('../pages/LicensePolicy'))
const ReviewCenter = lazyPage(() => import('../pages/ReviewCenter'))
const ReviewDetail = lazyPage(() => import('../pages/ReviewDetail'))
const RetestCenter = lazyPage(() => import('../pages/RetestCenter'))
const RetestDetail = lazyPage(() => import('../pages/RetestDetail'))
const ReportCenter = lazyPage(() => import('../pages/ReportCenter'))
// 客户门户（CUSTOMER）：独立只读壳，不进 Layout/CustomerGate；路由由 App 按 shell 字段单独渲染
const Portal = lazyPage(() => import('../pages/Portal'))
const ReportPreview = lazyPage(() => import('../pages/ReportPreview'))
const EvidenceCenter = lazyPage(() => import('../pages/EvidenceCenter'))
const ComplianceCenter = lazyPage(() => import('../pages/ComplianceCenter'))
const ComplianceDetail = lazyPage(() => import('../pages/ComplianceDetail'))
const AuditCenter = lazyPage(() => import('../pages/AuditCenter'))
const SystemSetting = lazyPage(() => import('../pages/SystemSetting'))
// 角色权限矩阵（ADMIN）：与 /settings 同一门禁口径——路由只要求登录，
// 管理员专属由 navGroups 的平台管理分区（adminOnly）控制入口显隐。
const RolePermissions = lazyPage(() => import('../pages/RolePermissions'))
const AiDetection = lazyPage(() => import('../pages/AiDetection'))
const BinaryCenter = lazyPage(() => import('../pages/BinaryCenter'))
// 企业仪表盘已并入仪表盘（2026-11-04 合并方案 A）：/enterprise 重定向到 /
const RemediationDrafts = lazyPage(() => import('../pages/RemediationDrafts'))
const RemediationPlans = lazyPage(() => import('../pages/RemediationPlans'))
const ToolInventory = lazyPage(() => import('../pages/ToolInventory'))
const CapabilityCenter = lazyPage(() => import('../pages/CapabilityCenter'))
const AgentPage = lazyPage(() => import('../pages/capability/AgentPage'))
const KnowledgePage = lazyPage(() => import('../pages/capability/KnowledgePage'))
const SkillsPage = lazyPage(() => import('../pages/capability/SkillsPage'))
const ToolDetail = lazyPage(() => import('../pages/ToolDetail'))
// AI 助手独立页（2026-12-14）：右侧抽屉保留为快捷入口，本页是可常驻的全屏对话面
const CopilotPage = lazyPage(() => import('../pages/CopilotPage'))

/** 旧链接兼容：/supply-tools/<key> 已并入 /tools/<key>（单工具页不再分两处） */
function LegacyToolRedirect() {
  const { toolKey } = useParams()
  return <Navigate to={`/tools/${toolKey}`} replace />
}

const CUSTOMER = 'customer'
const NONE = 'none'

/** 正式页面路由：驱动 App 的 <Route> 生成，也是导航存在性的校核基准。 */
export const PAGE_ROUTES = [
  { path: '/', Component: Dashboard, gate: CUSTOMER },
  { path: '/projects', Component: ProjectCenter, gate: CUSTOMER, nav: false },
  { path: '/customers', Component: CustomerCenter, gate: NONE, nav: false },
  { path: '/select-customer', Component: SelectCustomer, gate: NONE, nav: false },
  { path: '/customers/:customerId', Component: CustomerDetail, gate: NONE },
  { path: '/projects/:projectId', Component: ProjectDetail, gate: CUSTOMER },
  { path: '/change-password', Component: ChangePassword, gate: NONE, nav: false },
  { path: '/checklist', Component: ChecklistTemplateCenter, gate: CUSTOMER },
  { path: '/checklist/assessments', Component: AssessmentCenter, gate: CUSTOMER },
  { path: '/checklist/assessments/:assessmentId', Component: AssessmentDetail, gate: CUSTOMER },
  // 两条路径共用 ScanCenter：URL 决定打开哪个 Tab（状态即 URL，刷新/分享都不丢）
  { path: '/scans', Component: ScanCenter, gate: CUSTOMER },
  { path: '/scans/history', Component: ScanCenter, gate: CUSTOMER, nav: false },
  // 资产梳理分组的「上传制品扫描」入口（2026-12-17）：独立静态路径而非 /scans 查询串——
  // 导航路径要过 routes.registry.test 的孤儿校验（routeToRegExp 不认查询串）；
  // 页面读 ?projectId= 预填关联项目、?from=assets 提示返回位置，静态段排名高于 /scans/:scanId。
  { path: '/scans/upload', Component: ScanCenter, gate: CUSTOMER },
  { path: '/scans/:scanId', Component: ScanDetail, gate: CUSTOMER },
  { path: '/scans/:scanId/result', Component: ScanResult, gate: CUSTOMER },
  { path: '/assets', Component: AssetCenter, gate: CUSTOMER },
  { path: '/assets/:assetId', Component: AssetDetail, gate: CUSTOMER },
  { path: '/suppliers', Component: SupplierCenter, gate: CUSTOMER },
  { path: '/suppliers/:supplierId', Component: SupplierDetail, gate: CUSTOMER },
  { path: '/sbom', Component: SBOMCenter, gate: CUSTOMER },
  { path: '/sbom/:projectName', Component: SBOMDetail, gate: CUSTOMER },
  { path: '/sbom/compare', Component: SBOMCompare, gate: CUSTOMER, nav: false },
  { path: '/sbom/compare/:a/:b', Component: SBOMCompare, gate: CUSTOMER },
  { path: '/risks', Component: RiskCenter, gate: CUSTOMER },
  { path: '/risks/:riskId', Component: RiskDetail, gate: CUSTOMER },
  { path: '/topology', Component: SupplyChainGraph, gate: CUSTOMER },
  { path: '/license-policy', Component: LicensePolicy, gate: CUSTOMER },
  { path: '/reviews', Component: ReviewCenter, gate: CUSTOMER },
  { path: '/remediation-drafts', Component: RemediationDrafts, gate: CUSTOMER },
  { path: '/remediation-plans', Component: RemediationPlans, gate: CUSTOMER },
  { path: '/reviews/:reviewId', Component: ReviewDetail, gate: CUSTOMER },
  { path: '/retests', Component: RetestCenter, gate: CUSTOMER },
  { path: '/retests/:retestId', Component: RetestDetail, gate: CUSTOMER },
  { path: '/reports', Component: ReportCenter, gate: CUSTOMER },
  { path: '/reports/:reportId/preview', Component: ReportPreview, gate: CUSTOMER },
  { path: '/evidence', Component: EvidenceCenter, gate: CUSTOMER },
  { path: '/compliance', Component: ComplianceCenter, gate: CUSTOMER },
  { path: '/compliance/:controlId', Component: ComplianceDetail, gate: CUSTOMER },
  { path: '/audit', Component: AuditCenter, gate: CUSTOMER },
  { path: '/binary', Component: BinaryCenter, gate: CUSTOMER },
  { path: '/tools', Component: ToolInventory, gate: CUSTOMER },
{ path: '/capabilities', Component: CapabilityCenter, gate: CUSTOMER },
      { path: '/capabilities/agent', Component: AgentPage, gate: CUSTOMER },
      { path: '/capabilities/knowledge', Component: KnowledgePage, gate: CUSTOMER },
      { path: '/capabilities/skills', Component: SkillsPage, gate: CUSTOMER },
  { path: '/tools/:toolKey', Component: ToolDetail, gate: CUSTOMER },
  // AI 助手页不绑定业务资源（上下文固定 none），因此只要求登录，不要求先选客户
  { path: '/copilot', Component: CopilotPage, gate: NONE },
  // 客户门户（CUSTOMER）：只要求登录、独立最小壳；不出现在业务导航，由门户页自身承载。
  { path: '/portal', Component: Portal, gate: NONE, nav: false, shell: 'portal' },
  { path: '/settings', Component: SystemSetting, gate: CUSTOMER },
  { path: '/system/permissions', Component: RolePermissions, gate: CUSTOMER },
  { path: '/ai-config', Component: AiDetection, gate: CUSTOMER },
]

/** 旧链接别名：保留可用，但不进导航（legacy 标记便于统计与清理）。 */
export const LEGACY_PAGE_ROUTES = [
  { path: '/history/:scanId', Component: ScanDetail, gate: CUSTOMER, legacy: true },
  { path: '/findings/:cveId', Component: RiskDetail, gate: CUSTOMER, legacy: true },
  // 旧工具链接是纯跳转，改造前就不要求登录（保持原行为，避免匿名用户被弹去登录页）
  { path: '/supply-tools/:toolKey', Component: LegacyToolRedirect, gate: NONE, legacy: true, protect: false },
]

/** 纯跳转：老地址 → 新地址（replace 避免污染浏览器历史）。 */
export const REDIRECT_ROUTES = [
  { path: '/enterprise', to: '/' },
  { path: '/supply-tools', to: '/tools' },
  { path: '/scan', to: '/scans' },
  // 批量扫描页是伪造结果的假页面，2026-12-15 删除；老链接降级为跳转，避免 404
  { path: '/scans/batch', to: '/scans' },
  { path: '/scan/batch', to: '/scans' },
  { path: '/history', to: '/scans/history' },
  { path: '/findings', to: '/risks' },
  { path: '/policy', to: '/compliance' },
  { path: '/rules', to: '/settings' },
  { path: '/engines', to: '/tools' },
  { path: '/ai-detection', to: '/ai-config' },
]

/** 兜底：未知路径回到首页。 */
export const FALLBACK_PATH = '/'

/** 全部会被渲染的路径集合（供测试与调试断言使用）。 */
export const ALL_ROUTE_PATHS = [
  ...PAGE_ROUTES.map((r) => r.path),
  ...LEGACY_PAGE_ROUTES.map((r) => r.path),
  ...REDIRECT_ROUTES.map((r) => r.path),
]
