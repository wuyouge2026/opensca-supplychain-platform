// ═══════════════════════════════════════════════════════════
// Mock — 仪表盘统计
// 与 SQL 种子数据（scripts/dev-seed.sql）保持一致
// ═══════════════════════════════════════════════════════════

export interface DashboardStats {
  projectCount: number;
  scanCount: number;
  riskCount: number;
  sbomCount: number;
  assetCount: number;
  scanSuccessRate: number;    // 百分比
  complianceRate: number;     // 等保合规率
  avgRiskScore: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  /** 近 7 天每日新增风险 */
  riskTrend: { date: string; critical: number; high: number; medium: number; low: number; total: number }[];
  /** 近 7 天每日扫描数 */
  scanTrend: { date: string; completed: number; failed: number }[];
  /** 按生态分布 */
  ecosystemDistribution: { name: string; count: number; color: string }[];
  /** 按风险等级分布 */
  severityDistribution: { name: string; count: number; color: string }[];
  /** Top 风险组件 */
  topRiskComponents: { name: string; version: string; critical: number; high: number; score: number }[];
  /** 许可证分布 */
  licenseDistribution: { name: string; count: string; percent: number }[];
  /** 等保合规项 */
  complianceMatrix: { control: string; category: string; compliant: boolean; findingCount: number; gapDescription: string }[];
}

function day(offset: number): string {
  const d = new Date();
  d.setDate(d.getDate() - offset);
  return `${d.getMonth() + 1}/${d.getDate()}`;
}

export const dashboardStats: DashboardStats = {
  projectCount: 7,
  scanCount: 42,
  riskCount: 81,
  sbomCount: 18,
  assetCount: 893,
  scanSuccessRate: 95.2,
  complianceRate: 62.5,
  avgRiskScore: 55.5,
  criticalCount: 10,
  highCount: 24,
  mediumCount: 28,
  lowCount: 19,

  riskTrend: [
    { date: day(6), critical: 0, high: 3, medium: 5, low: 2, total: 10 },
    { date: day(5), critical: 2, high: 4, medium: 3, low: 1, total: 10 },
    { date: day(4), critical: 1, high: 5, medium: 4, low: 2, total: 12 },
    { date: day(3), critical: 3, high: 8, medium: 7, low: 3, total: 21 },
    { date: day(2), critical: 2, high: 2, medium: 6, low: 4, total: 14 },
    { date: day(1), critical: 0, high: 1, medium: 1, low: 0, total: 2 },
    { date: day(0), critical: 2, high: 1, medium: 2, low: 0, total: 5 },
  ],

  scanTrend: [
    { date: day(6), completed: 4, failed: 0 },
    { date: day(5), completed: 6, failed: 1 },
    { date: day(4), completed: 3, failed: 0 },
    { date: day(3), completed: 5, failed: 0 },
    { date: day(2), completed: 4, failed: 1 },
    { date: day(1), completed: 2, failed: 0 },
    { date: day(0), completed: 0, failed: 0 },
  ],

  ecosystemDistribution: [
    { name: 'Java (Maven)', count: 312, color: '#E76F00' },
    { name: 'JavaScript (NPM)', count: 245, color: '#F7DF1E' },
    { name: 'Python (PyPI)', count: 189, color: '#3776AB' },
    { name: 'Go', count: 98,   color: '#00ADD8' },
    { name: 'System (OS)', count: 49, color: '#999999' },
  ],

  severityDistribution: [
    { name: '严重 Critical', count: 10, color: '#FF3333' },
    { name: '高危 High',     count: 24, color: '#FF8000' },
    { name: '中危 Medium',   count: 28, color: '#FF8000' },
    { name: '低危 Low',      count: 19, color: '#339900' },
  ],

  topRiskComponents: [
    { name: 'spring-core',          version: '5.3.20', critical: 3, high: 1, score: 98 },
    { name: 'log4j-core',           version: '2.15.0', critical: 2, high: 1, score: 95 },
    { name: 'spring-boot-starter',   version: '2.7.0',  critical: 1, high: 0, score: 92 },
    { name: 'commons-collections',  version: '3.2.1',  critical: 0, high: 1, score: 75 },
    { name: 'fastjson',             version: '1.2.78', critical: 0, high: 1, score: 73 },
  ],

  licenseDistribution: [
    { name: 'Apache-2.0', count: '312', percent: 35 },
    { name: 'MIT',       count: '245', percent: 27 },
    { name: 'BSD-3-Clause', count: '89', percent: 10 },
    { name: 'GPL-2.0',   count: '34',  percent: 4 },
    { name: 'LGPL-3.0',  count: '23',  percent: 3 },
    { name: 'Unknown',   count: '190', percent: 21 },
  ],

  complianceMatrix: [
    { control: '身份鉴别',     category: '等保 2.0 三级', compliant: true,  findingCount: 2, gapDescription: '多因素认证已启用，剩余 2 台旧服务器未强制定期更换密码' },
    { control: '访问控制',     category: '等保 2.0 三级', compliant: true,  findingCount: 1, gapDescription: 'RBAC 覆盖 95% 资产，支付网关部分运维账号权限过大' },
    { control: '安全审计',     category: '等保 2.0 三级', compliant: true,  findingCount: 0, gapDescription: '7 天日志留存 + 实时告警，无缺口' },
    { control: '通信网络安全', category: '等保 2.0 三级', compliant: false, findingCount: 5, gapDescription: 'TLS 1.0/1.1 未在全量节点禁用；4 台内部服务使用自签名证书' },
    { control: '软件漏洞防护', category: '等保 2.0 三级', compliant: false, findingCount: 4, gapDescription: 'Log4Shell/Spring4Shell 等高危漏洞在支付网关未完成修复' },
    { control: '恶意代码防护', category: '等保 2.0 三级', compliant: true,  findingCount: 0, gapDescription: 'EDR 全量部署，离线升级通道正常' },
  ],
};
