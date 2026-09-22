// ═══════════════════════════════════════════════════════════
// Mock — 漏洞发现（Finding）
// 与 SQL 种子数据（scripts/dev-seed.sql）保持一致
// ═══════════════════════════════════════════════════════════

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingStatus = 'OPEN' | 'CONFIRMED' | 'REMEDIATING' | 'FIXED' | 'FALSE_POSITIVE' | 'CLOSED';
export type VexStatus = 'NOT_STARTED' | 'EXPLOITABLE' | 'NOT_AFFECTED' | 'FIXED' | 'FALSE_POSITIVE';

export interface Finding {
  id: string;
  title: string;
  cve: string;
  severity: Severity;
  cvss: number;
  cvssVector?: string;
  componentName: string;
  componentVersion: string;
  ecosystem: string;
  purl?: string;
  status: FindingStatus;
  /** VEX 可利用性判定 */
  vexStatus: VexStatus;
  vexJustification?: string;
  engine: string; // opensca / trivy / semgrep
  ruleId?: string;
  description: string;
  suggestion: string;
  projectId: string;
  projectName: string;
  scanTaskId: string;
  createdAtAgo: string; // "2 days ago" 友好展示
}

export const findings: Finding[] = [
  {
    id: 'f-001', title: 'Apache Log4j2 远程代码执行漏洞 (Log4Shell)',
    cve: 'CVE-2021-44228', severity: 'critical', cvss: 10.0,
    cvssVector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    componentName: 'log4j-core', componentVersion: '2.14.1', ecosystem: 'maven',
    purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
    status: 'OPEN', vexStatus: 'NOT_STARTED',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1001',
    description: 'JNDI 注入漏洞，攻击者可通过构造特殊 log 消息执行任意代码',
    suggestion: '升级至 log4j-core 2.15.0 或更高版本，同时设置 log4j2.formatMsgNoLookups=true',
    projectId: '1', projectName: 'ERP 核心系统',
    scanTaskId: 'DEMO-BT-001', createdAtAgo: '7 天前',
  },
  {
    id: 'f-002', title: 'Spring Framework RCE (Spring4Shell)',
    cve: 'CVE-2022-22965', severity: 'critical', cvss: 9.8,
    cvssVector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    componentName: 'spring-core', componentVersion: '5.3.20', ecosystem: 'maven',
    purl: 'pkg:maven/org.springframework/spring-core@5.3.20',
    status: 'CONFIRMED', vexStatus: 'NOT_AFFECTED',
    vexJustification: '项目未使用 Tomcat + WAR 部署模式',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1002',
    description: 'Spring Framework 数据绑定远程代码执行漏洞',
    suggestion: '升级至 Spring Framework 5.3.22+ 或 5.2.24+',
    projectId: '1', projectName: 'ERP 核心系统',
    scanTaskId: 'DEMO-BT-001', createdAtAgo: '7 天前',
  },
  {
    id: 'f-003', title: 'Apache Commons Collections 反序列化',
    cve: 'CVE-2015-7501', severity: 'high', cvss: 7.5,
    componentName: 'commons-collections', componentVersion: '3.2.1', ecosystem: 'maven',
    status: 'OPEN', vexStatus: 'NOT_STARTED',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1003',
    description: '经典反序列化链，可通过 ObjectInputStream 触发 RCE',
    suggestion: '升级至 commons-collections 3.2.2+ 或 4.1+',
    projectId: '1', projectName: 'ERP 核心系统',
    scanTaskId: 'DEMO-BT-001', createdAtAgo: '7 天前',
  },
  {
    id: 'f-004', title: 'Jackson-Databind 反序列化漏洞',
    cve: 'CVE-2021-27850', severity: 'high', cvss: 7.3,
    componentName: 'jackson-databind', componentVersion: '2.12.3', ecosystem: 'maven',
    status: 'FIXED', vexStatus: 'FIXED',
    vexJustification: '已升级至 2.15.0',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1004',
    description: 'Polymorphic Typing 反序列化漏洞',
    suggestion: '升级至 jackson-databind 2.12.6+',
    projectId: '1', projectName: 'ERP 核心系统',
    scanTaskId: 'DEMO-BT-001', createdAtAgo: '7 天前',
  },
  {
    id: 'f-005', title: 'Fastjson 反序列化 RCE',
    cve: 'CVE-2022-25845', severity: 'high', cvss: 7.5,
    componentName: 'fastjson', componentVersion: '1.2.78', ecosystem: 'maven',
    purl: 'pkg:maven/com.alibaba/fastjson@1.2.78',
    status: 'OPEN', vexStatus: 'NOT_STARTED',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1101',
    description: 'fastjson 1.x autotype 远程代码执行漏洞',
    suggestion: '升级至 fastjson 2.x 或切换至 Jackson',
    projectId: '2', projectName: 'OA 协同办公',
    scanTaskId: 'DEMO-BT-002', createdAtAgo: '4 小时前',
  },
  {
    id: 'f-006', title: 'axios 命令注入漏洞',
    cve: 'CVE-2021-3749', severity: 'medium', cvss: 5.6,
    componentName: 'axios', componentVersion: '0.21.1', ecosystem: 'npm',
    purl: 'pkg:npm/axios@0.21.1',
    status: 'OPEN', vexStatus: 'NOT_STARTED',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1102',
    description: 'axios 合并对象时可触发原型污染',
    suggestion: '升级至 axios 0.21.2+',
    projectId: '2', projectName: 'OA 协同办公',
    scanTaskId: 'DEMO-BT-002', createdAtAgo: '4 小时前',
  },
  {
    id: 'f-007', title: 'lodash 原型污染',
    cve: 'CVE-2020-8203', severity: 'high', cvss: 7.4,
    componentName: 'lodash', componentVersion: '4.17.11', ecosystem: 'npm',
    status: 'OPEN', vexStatus: 'NOT_STARTED',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1201',
    description: 'lodash zipObjectDeep 原型污染漏洞',
    suggestion: '升级至 lodash 4.17.19+',
    projectId: '3', projectName: 'CRM 客户管理',
    scanTaskId: 'DEMO-BT-003', createdAtAgo: '10 天前',
  },
  {
    id: 'f-008', title: 'jsonwebtoken 算法混淆攻击',
    cve: 'CVE-2022-23529', severity: 'critical', cvss: 9.8,
    componentName: 'jsonwebtoken', componentVersion: '8.5.1', ecosystem: 'npm',
    purl: 'pkg:npm/jsonwebtoken@8.5.1',
    status: 'CONFIRMED', vexStatus: 'EXPLOITABLE',
    vexJustification: '生产环境使用 RS256，仍需升级',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1202',
    description: 'JWT 算法混淆（None），攻击者可伪造任意 token',
    suggestion: '升级至 jsonwebtoken 9.0.0+，禁用 HS256',
    projectId: '3', projectName: 'CRM 客户管理',
    scanTaskId: 'DEMO-BT-003', createdAtAgo: '10 天前',
  },
  {
    id: 'f-009', title: 'Apache Log4j2 RCE (Log4Shell)',
    cve: 'CVE-2021-44228', severity: 'critical', cvss: 9.0,
    componentName: 'log4j-core', componentVersion: '2.15.0', ecosystem: 'maven',
    status: 'OPEN', vexStatus: 'NOT_STARTED',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1301',
    description: 'Log4j 2.15.0 仍可通过 JNDI 绕过，需 2.17.1+',
    suggestion: '升级至 log4j-core 2.17.1+ 并移除 JNDI 相关配置',
    projectId: '4', projectName: '支付网关',
    scanTaskId: 'DEMO-BT-004', createdAtAgo: '3 天前',
  },
  {
    id: 'f-010', title: 'Spring Framework 远程代码执行',
    cve: 'CVE-2022-22965', severity: 'critical', cvss: 9.8,
    componentName: 'spring-core', componentVersion: '5.3.20', ecosystem: 'maven',
    status: 'OPEN', vexStatus: 'NOT_STARTED',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1302',
    description: '支付网关核心依赖，直接 RCE 可导致资金风险',
    suggestion: '升级至 Spring Framework 5.3.22+',
    projectId: '4', projectName: '支付网关',
    scanTaskId: 'DEMO-BT-004', createdAtAgo: '3 天前',
  },
  {
    id: 'f-011', title: 'Go gRPC TLS 证书验证绕过',
    cve: 'CVE-2022-21724', severity: 'high', cvss: 7.5,
    componentName: 'grpc-go', componentVersion: 'v1.45.0', ecosystem: 'golang',
    purl: 'pkg:golang/google.golang.org/grpc@v1.45.0',
    status: 'OPEN', vexStatus: 'NOT_STARTED',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1303',
    description: 'gRPC 客户端 TLS 证书校验可被绕过',
    suggestion: '升级至 grpc-go v1.45.1+',
    projectId: '4', projectName: '支付网关',
    scanTaskId: 'DEMO-BT-004', createdAtAgo: '3 天前',
  },
  {
    id: 'f-012', title: 'OpenSSL ASN.1 解析堆溢出',
    cve: 'CVE-2022-3602', severity: 'critical', cvss: 9.8,
    componentName: 'openssl (system)', componentVersion: '1.1.1k', ecosystem: 'system',
    status: 'OPEN', vexStatus: 'NOT_STARTED',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1304',
    description: 'X.509 证书解析可触发栈溢出',
    suggestion: '升级系统 OpenSSL 至 1.1.1q+',
    projectId: '4', projectName: '支付网关',
    scanTaskId: 'DEMO-BT-004', createdAtAgo: '3 天前',
  },
  {
    id: 'f-013', title: 'Django SQL 注入（潜在）',
    cve: 'CVE-2021-44420', severity: 'medium', cvss: 5.4,
    componentName: 'django', componentVersion: '3.2.13', ecosystem: 'pypi',
    purl: 'pkg:pypi/django@3.2.13',
    status: 'OPEN', vexStatus: 'NOT_STARTED',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1401',
    description: 'QuerySet.order_by() 中可被注入',
    suggestion: '升级至 Django 3.2.15+',
    projectId: '5', projectName: '数据中台',
    scanTaskId: 'DEMO-BT-005', createdAtAgo: '5 天前',
  },
  {
    id: 'f-014', title: 'Spring Boot Actuator RCE',
    cve: 'CVE-2022-22965', severity: 'critical', cvss: 9.8,
    componentName: 'spring-boot-starter', componentVersion: '2.7.0', ecosystem: 'maven',
    status: 'CONFIRMED', vexStatus: 'EXPLOITABLE',
    vexJustification: '已在内网测试环境复现',
    engine: 'opensca', ruleId: 'OPENSCAN-RULE-1602',
    description: 'Actuator + Spring Framework 组合 RCE',
    suggestion: '升级 Spring Framework 5.3.22+ 或禁用 Actuator',
    projectId: '7', projectName: '演示-微服务集群',
    scanTaskId: 'DEMO-BT-008', createdAtAgo: '6 天前',
  },
];

export const criticalFindings = findings.filter(f => f.severity === 'critical');
export const openFindings = findings.filter(f => f.status === 'OPEN');
export const exploitableFindings = findings.filter(f => f.vexStatus === 'EXPLOITABLE');
