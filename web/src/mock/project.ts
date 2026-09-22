// ═══════════════════════════════════════════════════════════
// Mock — 项目中心（ProjectCenter）
// 与 SQL 种子数据（scripts/dev-seed.sql）保持一致
// ═══════════════════════════════════════════════════════════

export type ProjectStatus = 'ACTIVE' | 'ARCHIVED';

export interface Project {
  id: string;
  name: string;
  code: string;
  supplierName: string;
  owner: string;
  status: ProjectStatus;
  description: string;
  tenantId: number;
  workspaceId: number;
  /** 综合风险评分 0-100，越高越危险 */
  riskScore: number;
  /** 最近一次扫描时间 */
  lastScanAt?: string;
  /** 累计扫描次数 */
  scanCount: number;
  /** 累计发现漏洞数 */
  findingCount: number;
  /** 资产（组件）数量 */
  assetCount: number;
  /** 严重漏洞 */
  criticalCount: number;
  /** 高危漏洞 */
  highCount: number;
  /** 生态 */
  ecosystems: string[];
  createdAt: string;
}

export const projects: Project[] = [
  {
    id: '1', name: 'ERP 核心系统', code: 'ERP',
    supplierName: '北京云供应链科技有限公司', owner: '张三',
    status: 'ACTIVE', description: 'Java Spring Boot 单体应用，企业核心业务',
    tenantId: 1, workspaceId: 1,
    riskScore: 45, lastScanAt: '2026-09-14T10:23:00Z',
    scanCount: 12, findingCount: 8, assetCount: 156,
    criticalCount: 2, highCount: 3, ecosystems: ['maven'],
    createdAt: '2026-06-01T08:00:00Z',
  },
  {
    id: '2', name: 'OA 协同办公', code: 'OA',
    supplierName: '上海 OA 软件股份公司', owner: '李四',
    status: 'ACTIVE', description: 'Vue + Spring Boot 前后端分离',
    tenantId: 1, workspaceId: 2,
    riskScore: 63, lastScanAt: '2026-09-17T02:10:00Z',
    scanCount: 8, findingCount: 15, assetCount: 89,
    criticalCount: 0, highCount: 4, ecosystems: ['maven', 'npm'],
    createdAt: '2026-06-15T08:00:00Z',
  },
  {
    id: '3', name: 'CRM 客户管理', code: 'CRM',
    supplierName: '深圳 CRM 科技有限公司', owner: '王五',
    status: 'ACTIVE', description: 'React + Node.js 微服务架构',
    tenantId: 1, workspaceId: 2,
    riskScore: 42, lastScanAt: '2026-09-11T08:00:00Z',
    scanCount: 15, findingCount: 67, assetCount: 234,
    criticalCount: 1, highCount: 22, ecosystems: ['npm'],
    createdAt: '2026-05-20T08:00:00Z',
  },
  {
    id: '4', name: '支付网关', code: 'PAY-GW',
    supplierName: '杭州支付技术有限公司', owner: '赵六',
    status: 'ACTIVE', description: 'Go + Rust 混合技术栈，资金安全敏感',
    tenantId: 1, workspaceId: 2,
    riskScore: 82, lastScanAt: '2026-09-18T14:35:00Z',
    scanCount: 5, findingCount: 23, assetCount: 45,
    criticalCount: 5, highCount: 8, ecosystems: ['maven', 'golang'],
    createdAt: '2026-04-10T08:00:00Z',
  },
  {
    id: '5', name: '数据中台', code: 'DATA',
    supplierName: '成都大数据技术公司', owner: '钱七',
    status: 'ACTIVE', description: 'Python (FastAPI) + Spark 数据分析平台',
    tenantId: 1, workspaceId: 3,
    riskScore: 23, lastScanAt: '2026-09-16T09:10:00Z',
    scanCount: 6, findingCount: 4, assetCount: 234,
    criticalCount: 0, highCount: 1, ecosystems: ['pypi'],
    createdAt: '2026-07-01T08:00:00Z',
  },
  {
    id: '6', name: '供应链管理', code: 'SCM',
    supplierName: '广州供应链解决方案公司', owner: '孙八',
    status: 'ARCHIVED', description: '原 SCM 系统，已迁移至新平台',
    tenantId: 1, workspaceId: 3,
    riskScore: 68, lastScanAt: '2026-07-31T16:00:00Z',
    scanCount: 4, findingCount: 11, assetCount: 67,
    criticalCount: 0, highCount: 3, ecosystems: ['maven', 'npm'],
    createdAt: '2025-10-01T08:00:00Z',
  },
  {
    id: '7', name: '演示-微服务集群', code: 'DEMO-MC',
    supplierName: '—', owner: 'demo',
    status: 'ACTIVE', description: '微服务拓扑、跨服务依赖演示项目',
    tenantId: 2, workspaceId: 4,
    riskScore: 55, lastScanAt: '2026-09-15T11:20:00Z',
    scanCount: 3, findingCount: 15, assetCount: 102,
    criticalCount: 3, highCount: 5, ecosystems: ['maven'],
    createdAt: '2026-08-15T08:00:00Z',
  },
];

export const demoProjects: Project[] = projects.filter(p => p.tenantId === 2);
