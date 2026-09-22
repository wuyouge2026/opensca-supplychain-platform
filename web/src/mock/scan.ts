// ═══════════════════════════════════════════════════════════
// Mock — 扫描任务（Scan）
// 与 SQL 种子数据（scripts/dev-seed.sql）保持一致
// ═══════════════════════════════════════════════════════════

export type ScanStatus = 'CREATED' | 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'CANCELLED';

export interface Scan {
  id: string;
  businessTaskId: string;
  scannerTaskId: string;
  projectId: string;
  projectName: string;
  status: ScanStatus;
  progress: number;
  engine: string;
  formats: string[];
  overallScore?: number;
  overallLevel?: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  totalComponents?: number;
  totalFindings?: number;
  criticalCount?: number;
  highCount?: number;
  mediumCount?: number;
  lowCount?: number;
  errorMessage?: string;
  inputSource?: string;
  resultKey?: string;
  reportKeys?: string[];
  createdAt: string;
  startedAt?: string;
  completedAt?: string;
}

export const scans: Scan[] = [
  {
    id: '1', businessTaskId: 'DEMO-BT-007', scannerTaskId: 'scanner-007',
    projectId: '1', projectName: 'ERP 核心系统',
    status: 'CREATED', progress: 0, engine: 'Trivy+OpenSCA+Semgrep',
    formats: ['html', 'json', 'cyclonedx', 'pdf'],
    createdAt: new Date(Date.now() - 30 * 60_000).toISOString(),
  },
  {
    id: '2', businessTaskId: 'DEMO-BT-002', scannerTaskId: 'scanner-002',
    projectId: '2', projectName: 'OA 协同办公',
    status: 'RUNNING', progress: 65, engine: 'Trivy+OpenSCA',
    formats: ['html', 'json'],
    createdAt: new Date(Date.now() - 4 * 3600_000).toISOString(),
    startedAt: new Date(Date.now() - 3 * 3600_000).toISOString(),
  },
  {
    id: '3', businessTaskId: 'DEMO-BT-001', scannerTaskId: 'scanner-001',
    projectId: '1', projectName: 'ERP 核心系统',
    status: 'COMPLETED', progress: 100, engine: 'OpenSCA',
    formats: ['html', 'json', 'cyclonedx'],
    overallScore: 45.3, overallLevel: 'HIGH',
    totalComponents: 156, totalFindings: 8,
    criticalCount: 2, highCount: 3, mediumCount: 2, lowCount: 1,
    inputSource: 'artifacts/erp/source.tar.gz',
    resultKey: 'results/erp-20260821.json',
    reportKeys: ['reports/erp-20260821.html', 'reports/erp-20260821.pdf'],
    createdAt: new Date(Date.now() - 7 * 86400_000).toISOString(),
    startedAt: new Date(Date.now() - 7 * 86400_000).toISOString(),
    completedAt: new Date(Date.now() - 7 * 86400_000).toISOString(),
  },
  {
    id: '4', businessTaskId: 'DEMO-BT-004', scannerTaskId: 'scanner-004',
    projectId: '4', projectName: '支付网关',
    status: 'COMPLETED', progress: 100, engine: 'Trivy+OpenSCA',
    formats: ['html', 'json', 'cyclonedx'],
    overallScore: 82.1, overallLevel: 'CRITICAL',
    totalComponents: 89, totalFindings: 23,
    criticalCount: 5, highCount: 8, mediumCount: 7, lowCount: 3,
    inputSource: 'artifacts/paygw/source.tar.gz',
    resultKey: 'results/paygw-20260824.json',
    reportKeys: ['reports/paygw-20260824.html'],
    createdAt: new Date(Date.now() - 3 * 86400_000).toISOString(),
    startedAt: new Date(Date.now() - 3 * 86400_000).toISOString(),
    completedAt: new Date(Date.now() - 3 * 86400_000).toISOString(),
  },
  {
    id: '5', businessTaskId: 'DEMO-BT-005', scannerTaskId: 'scanner-005',
    projectId: '5', projectName: '数据中台',
    status: 'COMPLETED', progress: 100, engine: 'OpenSCA',
    formats: ['html', 'json'],
    overallScore: 22.8, overallLevel: 'LOW',
    totalComponents: 234, totalFindings: 4,
    criticalCount: 0, highCount: 1, mediumCount: 2, lowCount: 1,
    resultKey: 'results/data-20260823.json',
    reportKeys: ['reports/data-20260823.html'],
    createdAt: new Date(Date.now() - 5 * 86400_000).toISOString(),
    startedAt: new Date(Date.now() - 5 * 86400_000).toISOString(),
    completedAt: new Date(Date.now() - 5 * 86400_000).toISOString(),
  },
  {
    id: '6', businessTaskId: 'DEMO-BT-003', scannerTaskId: 'scanner-003',
    projectId: '3', projectName: 'CRM 客户管理',
    status: 'FAILED', progress: 30, engine: 'OpenSCA',
    formats: ['html', 'json'],
    errorMessage: 'OpenSCA CLI 执行超时（180s）',
    createdAt: new Date(Date.now() - 10 * 86400_000).toISOString(),
    startedAt: new Date(Date.now() - 10 * 86400_000).toISOString(),
  },
  {
    id: '7', businessTaskId: 'DEMO-BT-008', scannerTaskId: 'scanner-008',
    projectId: '7', projectName: '演示-微服务集群',
    status: 'COMPLETED', progress: 100, engine: 'Trivy+OpenSCA+Semgrep',
    formats: ['html', 'json', 'cyclonedx'],
    overallScore: 55.2, overallLevel: 'MEDIUM',
    totalComponents: 102, totalFindings: 15,
    criticalCount: 3, highCount: 5, mediumCount: 5, lowCount: 2,
    resultKey: 'results/demo-20260822.json',
    reportKeys: ['reports/demo-20260822.html', 'reports/demo-20260822.json'],
    createdAt: new Date(Date.now() - 6 * 86400_000).toISOString(),
    startedAt: new Date(Date.now() - 6 * 86400_000).toISOString(),
    completedAt: new Date(Date.now() - 6 * 86400_000).toISOString(),
  },
];

export const recentScans = [...scans].sort((a, b) => +new Date(b.createdAt) - +new Date(a.createdAt));
export const runningScans = scans.filter(s => s.status === 'RUNNING');
export const failedScans = scans.filter(s => s.status === 'FAILED');
