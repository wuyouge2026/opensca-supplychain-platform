-- ═══════════════════════════════════════════════════════════
-- OpenSCA Supply Chain Platform — 演示环境种子数据
-- ═══════════════════════════════════════════════════════════
--
-- 覆盖表（按依赖顺序）：
--   tenant, workspace, project, supplier,
--   asset, scan_task, scan_result, finding, finding_review, finding_retest,
--   report, sbom_record, audit_log, system_setting, license_policy,
--   component_node, component_edge, copilot_conversation, copilot_message,
--   remediation_draft
--
-- 设计原则：
--   1. 幂等 — 每条 INSERT 都用 INSERT IGNORE + 业务键冲突保护
--   2. 租户隔离 — 含主租户(id=1 默认) + 演示租户(DEMO-T)两套数据
--   3. 真实漏洞 — 用真实 CVE/CVSS/CNNVD 数据
--   4. 时间分布 — 扫描任务跨越近 30 天，方便看趋势图
--   5. 可回滚 — 所有记录带 DEMO- 前缀，一键清空
--
-- 使用：
--   docker exec -i opensca-mysql mysql -uopensca -p<pwd> opensca < scripts/dev-seed.sql
--   或：mysql -h 127.0.0.1 -P 3307 -uopensca -p opensca < scripts/dev-seed.sql
--
-- 回滚：
--   docker exec -i opensca-mysql mysql -uopensca -p<pwd> opensca < scripts/dev-seed-rollback.sql
-- ═══════════════════════════════════════════════════════════

SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

-- ──────────────────────────────────────────────────────────
-- 1. 租户 / 工作区
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO tenant (id, name, code, status) VALUES
  (1, '默认租户',   'DEFAULT', 'ACTIVE'),
  (2, '演示租户',   'DEMO-T',  'ACTIVE');

INSERT IGNORE INTO workspace (id, tenant_id, name, code) VALUES
  (1, 1, '默认工作区', 'DEFAULT-WS'),
  (2, 1, '生产环境',   'PROD-WS'),
  (3, 1, '测试环境',   'TEST-WS'),
  (4, 2, '演示工作区', 'DEMO-WS');

-- ──────────────────────────────────────────────────────────
-- 2. 项目（6 个覆盖不同技术栈 + 1 个微服务项目）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO project
  (id, tenant_id, workspace_id, name, code, supplier_name, owner, status, description)
VALUES
  (1, 1, 1, 'ERP 核心系统',   'ERP',     '北京云供应链科技有限公司',  '张三', 'ACTIVE', 'Java Spring Boot 单体应用，企业核心业务'),
  (2, 1, 2, 'OA 协同办公',    'OA',      '上海 OA 软件股份公司',      '李四', 'ACTIVE', 'Vue + Spring Boot 前后端分离'),
  (3, 1, 2, 'CRM 客户管理',   'CRM',     '深圳 CRM 科技有限公司',     '王五', 'ACTIVE', 'React + Node.js 微服务架构'),
  (4, 1, 2, '支付网关',       'PAY-GW',  '杭州支付技术有限公司',       '赵六', 'ACTIVE', 'Go + Rust 混合技术栈，资金安全敏感'),
  (5, 1, 3, '数据中台',       'DATA',    '成都大数据技术公司',         '钱七', 'ACTIVE', 'Python (FastAPI) + Spark 数据分析平台'),
  (6, 1, 3, '供应链管理',     'SCM',     '广州供应链解决方案公司',     '孙八', 'ARCHIVED', '原 SCM 系统，已迁移至新平台'),
  (7, 2, 4, '演示-微服务集群', 'DEMO-MC', '—',                        'demo', 'ACTIVE', '微服务拓扑、跨服务依赖演示项目');

-- ──────────────────────────────────────────────────────────
-- 3. 供应商
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO supplier (id, name, code, contact, status) VALUES
  (1, 'Apache Software Foundation', 'SUP-ASF',    'security@apache.org',  'ACTIVE'),
  (2, 'Fastjson (阿里巴巴)',         'SUP-FJ',     'security@alibaba.com', 'ACTIVE'),
  (3, 'Spring (VMware)',            'SUP-SPRING', 'security@spring.io',   'ACTIVE'),
  (4, 'NPM Community',              'SUP-NPM',    'security@npmjs.org',   'ACTIVE'),
  (5, 'Maven Central',              'SUP-MAVEN',  '—',                    'ACTIVE'),
  (6, 'PyPI Community',             'SUP-PYPI',   'security@pypi.org',    'ACTIVE');

-- ──────────────────────────────────────────────────────────
-- 4. 资产（每个项目若干组件，覆盖不同生态）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO asset
  (project_id, name, version, ecosystem, purl, license)
VALUES
  -- ERP (Java)
  (1, 'log4j-core',      '2.14.1', 'maven',   'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',       'Apache-2.0'),
  (1, 'spring-core',     '5.3.20', 'maven',   'pkg:maven/org.springframework/spring-core@5.3.20',            'Apache-2.0'),
  (1, 'commons-collections', '3.2.1', 'maven', 'pkg:maven/commons-collections/commons-collections@3.2.1', 'Apache-2.0'),
  (1, 'jackson-databind','2.12.3', 'maven',   'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.12.3','Apache-2.0'),
  (1, 'mysql-connector', '8.0.25', 'maven',   'pkg:maven/mysql/mysql-connector-java@8.0.25',                 'GPL-2.0'),
  -- OA (Java + Vue)
  (2, 'spring-core',     '5.3.18', 'maven',   'pkg:maven/org.springframework/spring-core@5.3.18',            'Apache-2.0'),
  (2, 'fastjson',        '1.2.78', 'maven',   'pkg:maven/com.alibaba/fastjson@1.2.78',                       'Apache-2.0'),
  (2, 'axios',           '0.21.1', 'npm',     'pkg:npm/axios@0.21.1',                                        'MIT'),
  (2, 'lodash',          '4.17.21','npm',     'pkg:npm/lodash@4.17.21',                                      'MIT'),
  -- CRM (Node.js)
  (3, 'lodash',          '4.17.11','npm',     'pkg:npm/lodash@4.17.11',                                      'MIT'),
  (3, 'express',         '4.17.1', 'npm',     'pkg:npm/express@4.17.1',                                      'MIT'),
  (3, 'mongoose',        '5.13.15','npm',     'pkg:npm/mongoose@5.13.15',                                    'MIT'),
  (3, 'jsonwebtoken',    '8.5.1',  'npm',     'pkg:npm/jsonwebtoken@8.5.1',                                  'MIT'),
  -- 支付网关 (Go + Java)
  (4, 'spring-core',     '5.3.20', 'maven',   'pkg:maven/org.springframework/spring-core@5.3.20',            'Apache-2.0'),
  (4, 'log4j-core',      '2.15.0', 'maven',   'pkg:maven/org.apache.logging.log4j/log4j-core@2.15.0',       'Apache-2.0'),
  (4, 'grpc-go',         '1.45.0', 'golang',  'pkg:golang/google.golang.org/grpc@v1.45.0',                   'Apache-2.0'),
  (4, 'go-json-rest',    '3.0.0',  'golang',  'pkg:golang/github.com/ant0ine/go-json-rest@v3.0.0',           'MIT'),
  -- 数据中台 (Python)
  (5, 'django',          '3.2.13', 'pypi',    'pkg:pypi/django@3.2.13',                                      'BSD-3-Clause'),
  (5, 'celery',          '5.1.2',  'pypi',    'pkg:pypi/celery@5.1.2',                                       'BSD-3-Clause'),
  (5, 'cryptography',    '3.4.8',  'pypi',    'pkg:pypi/cryptography@3.4.8',                                 'Apache-2.0'),
  (5, 'numpy',           '1.21.2', 'pypi',    'pkg:pypi/numpy@1.21.2',                                       'BSD-3-Clause'),
  -- 演示微服务
  (7, 'spring-boot-starter', '2.7.0', 'maven','pkg:maven/org.springframework.boot/spring-boot-starter@2.7.0', 'Apache-2.0'),
  (7, 'log4j-core',      '2.17.0', 'maven',   'pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0',        'Apache-2.0');

-- ──────────────────────────────────────────────────────────
-- 5. 扫描任务（status 分布：COMPLETED / RUNNING / FAILED / CREATED）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO scan_task
  (id, tenant_id, project_id, business_task_id, project_name, scanner_task_id,
   input_object_key, output_prefix, source_object_name, formats_json,
   status, progress, summary_json, result_object_key, report_object_keys_json, error_message,
   created_at, updated_at)
VALUES
  -- ERP 最近扫描
  (1, 1, 1, 'DEMO-BT-001', 'ERP 核心系统', 'scanner-001',
   'artifacts/erp/source.tar.gz', 'artifacts/erp/20260821', 'source.tar.gz', '["html","json","cyclonedx"]',
   'COMPLETED', 100,
   CAST('{"overall_score":45.3,"total_findings":8,"by_severity":{"critical":2,"high":3,"medium":2,"low":1}}' AS JSON),
   'results/erp-20260821.json', CAST('["reports/erp-20260821.html","reports/erp-20260821.pdf"]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 7 DAY), DATE_SUB(NOW(), INTERVAL 7 DAY)),

  -- OA 运行中
  (2, 1, 2, 'DEMO-BT-002', 'OA 协同办公', 'scanner-002',
   'artifacts/oa/source.tar.gz', 'artifacts/oa/20260825', 'source.tar.gz', '["html","json"]',
   'RUNNING', 65, CAST('{}' AS JSON), '', CAST('[]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 4 HOUR), DATE_SUB(NOW(), INTERVAL 3 HOUR)),

  -- CRM 失败
  (3, 1, 3, 'DEMO-BT-003', 'CRM 客户管理', 'scanner-003',
   'artifacts/crm/source.tar.gz', 'artifacts/crm/20260820', 'source.tar.gz', '["html","json"]',
   'FAILED', 30, CAST('{}' AS JSON), '', CAST('[]' AS JSON), 'OpenSCA CLI 执行超时（180s）',
   DATE_SUB(NOW(), INTERVAL 10 DAY), DATE_SUB(NOW(), INTERVAL 10 DAY)),

  -- 支付网关 — 高风险
  (4, 1, 4, 'DEMO-BT-004', '支付网关', 'scanner-004',
   'artifacts/paygw/source.tar.gz', 'artifacts/paygw/20260824', 'source.tar.gz', '["html","json","cyclonedx"]',
   'COMPLETED', 100,
   CAST('{"overall_score":82.1,"total_findings":23,"by_severity":{"critical":5,"high":8,"medium":7,"low":3}}' AS JSON),
   'results/paygw-20260824.json', CAST('["reports/paygw-20260824.html"]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 3 DAY), DATE_SUB(NOW(), INTERVAL 3 DAY)),

  -- 数据中台 — 低风险
  (5, 1, 5, 'DEMO-BT-005', '数据中台', 'scanner-005',
   'artifacts/data/source.tar.gz', 'artifacts/data/20260823', 'source.tar.gz', '["html","json"]',
   'COMPLETED', 100,
   CAST('{"overall_score":22.8,"total_findings":4,"by_severity":{"critical":0,"high":1,"medium":2,"low":1}}' AS JSON),
   'results/data-20260823.json', CAST('["reports/data-20260823.html"]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 5 DAY), DATE_SUB(NOW(), INTERVAL 5 DAY)),

  -- 归档项目（历史扫描）
  (6, 1, 6, 'DEMO-BT-006', '供应链管理', 'scanner-006',
   'artifacts/scm/source.tar.gz', 'artifacts/scm/20260715', 'source.tar.gz', '["html","json"]',
   'COMPLETED', 100,
   CAST('{"overall_score":67.5,"total_findings":11}' AS JSON),
   'results/scm-20260715.json', CAST('["reports/scm-20260715.html"]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 45 DAY), DATE_SUB(NOW(), INTERVAL 45 DAY)),

  -- 刚创建（等待调度）
  (7, 1, 1, 'DEMO-BT-007', 'ERP 核心系统', 'scanner-007',
   'artifacts/erp/source-v2.tar.gz', 'artifacts/erp/20260826', 'source-v2.tar.gz', '["html","json","cyclonedx","pdf"]',
   'CREATED', 0, CAST('{}' AS JSON), '', CAST('[]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 30 MINUTE), DATE_SUB(NOW(), INTERVAL 30 MINUTE)),

  -- 演示租户
  (8, 2, 7, 'DEMO-BT-008', '演示-微服务集群', 'scanner-008',
   'artifacts/demo/source.tar.gz', 'artifacts/demo/20260822', 'source.tar.gz', '["html","json","cyclonedx"]',
   'COMPLETED', 100,
   CAST('{"overall_score":55.2,"total_findings":15,"by_severity":{"critical":3,"high":5,"medium":5,"low":2}}' AS JSON),
   'results/demo-20260822.json', CAST('["reports/demo-20260822.html","reports/demo-20260822.json"]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 6 DAY), DATE_SUB(NOW(), INTERVAL 6 DAY));

-- ──────────────────────────────────────────────────────────
-- 6. 扫描结果（scan_result 表，与 scan_task 一一对应）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO scan_result
  (scan_task_id, business_task_id, overall_score, overall_level,
   total_components, total_findings, summary_json)
SELECT id, business_task_id,
  CASE business_task_id
    WHEN 'DEMO-BT-001' THEN 45.3 WHEN 'DEMO-BT-004' THEN 82.1
    WHEN 'DEMO-BT-005' THEN 22.8 WHEN 'DEMO-BT-006' THEN 67.5
    WHEN 'DEMO-BT-008' THEN 55.2 ELSE NULL END,
  CASE business_task_id
    WHEN 'DEMO-BT-001' THEN 'HIGH'   WHEN 'DEMO-BT-004' THEN 'CRITICAL'
    WHEN 'DEMO-BT-005' THEN 'LOW'    WHEN 'DEMO-BT-006' THEN 'MEDIUM'
    WHEN 'DEMO-BT-008' THEN 'MEDIUM' ELSE '' END,
  CASE business_task_id
    WHEN 'DEMO-BT-001' THEN 156  WHEN 'DEMO-BT-004' THEN 89
    WHEN 'DEMO-BT-005' THEN 234  WHEN 'DEMO-BT-006' THEN 67
    WHEN 'DEMO-BT-008' THEN 102  ELSE 0 END,
  CASE business_task_id
    WHEN 'DEMO-BT-001' THEN 8    WHEN 'DEMO-BT-004' THEN 23
    WHEN 'DEMO-BT-005' THEN 4    WHEN 'DEMO-BT-006' THEN 11
    WHEN 'DEMO-BT-008' THEN 15   ELSE 0 END,
  summary_json
FROM scan_task
WHERE business_task_id IN ('DEMO-BT-001','DEMO-BT-004','DEMO-BT-005','DEMO-BT-006','DEMO-BT-008')
  AND NOT EXISTS (SELECT 1 FROM scan_result r WHERE r.business_task_id = scan_task.business_task_id);

-- ──────────────────────────────────────────────────────────
-- 7. 漏洞发现（finding）— 真实 CVE，含 VEX 字段
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO finding
  (scan_task_id, project_id, title, severity, component_name, component_version,
   status, raw_json, vex_status, vex_justification, vex_source,
   vex_updated_by, vex_updated_at, created_at)
SELECT st.id, st.project_id, t.title, t.severity, t.component, t.version,
  t.finding_status,
  CAST(CONCAT('{',
    '"cve_id":"', t.cve, '",',
    '"cvss_score":', t.cvss, ',',
    '"cvss_vector":"', t.cvss_vector, '",',
    '"rule_id":"', t.rule_id, '",',
    '"description":"', t.description, '",',
    '"suggestion":"', t.suggestion, '",',
    '"engine":"opensca"',
  '}') AS JSON),
  t.vex_status, t.vex_justification, 'MANUAL',
  CASE WHEN t.vex_status != 'NOT_STARTED' THEN 'admin' ELSE NULL END,
  CASE WHEN t.vex_status != 'NOT_STARTED' THEN DATE_SUB(NOW(), INTERVAL 2 DAY) ELSE NULL END,
  st.created_at
FROM scan_task st
JOIN (
  -- ERP: log4j-shell + spring4shell
  -- 注意：子查询每行的 bt 字段必须与 scan_task.business_task_id 精确匹配，
  --       否则 JOIN ON TRUE 会导致笛卡尔积（finding 数 = 模板数 × 任务数）
  SELECT 'DEMO-BT-001' AS bt, 'Apache Log4j2 远程代码执行漏洞 (Log4Shell)' AS title, 'critical' AS severity,
         'log4j-core' AS component, '2.14.1' AS version, 'OPEN' AS finding_status,
         'CVE-2021-44228' AS cve, 10.0 AS cvss, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' AS cvss_vector,
         'OPENSCAN-RULE-1001' AS rule_id,
         'JNDI 注入漏洞，攻击者可通过构造特殊 log 消息执行任意代码' AS description,
         '升级至 log4j-core 2.15.0 或更高版本，同时设置 log4j2.formatMsgNoLookups=true' AS suggestion,
         'NOT_STARTED' AS vex_status, NULL AS vex_justification
  UNION ALL
  SELECT 'DEMO-BT-001', 'Spring Framework RCE (Spring4Shell)', 'critical', 'spring-core', '5.3.20', 'CONFIRMED',
         'CVE-2022-22965', 9.8, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'OPENSCAN-RULE-1002',
         'Spring Framework 数据绑定远程代码执行漏洞',
         '升级至 Spring Framework 5.3.22+ 或 5.2.24+',
         'NOT_AFFECTED', '项目未使用 Tomcat + WAR 部署模式'

  UNION ALL
  SELECT 'DEMO-BT-001', 'Apache Commons Collections 反序列化', 'high', 'commons-collections', '3.2.1', 'OPEN',
         'CVE-2015-7501', 7.5, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'OPENSCAN-RULE-1003',
         '经典反序列化链，可通过 ObjectInputStream 触发 RCE',
         '升级至 commons-collections 3.2.2+ 或 4.1+',
         'NOT_STARTED', NULL
  UNION ALL
  SELECT 'DEMO-BT-001', 'Jackson-Databind 反序列化漏洞', 'high', 'jackson-databind', '2.12.3', 'FIXED',
         'CVE-2021-27850', 7.3, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'OPENSCAN-RULE-1004',
         'Polymorphic Typing 反序列化漏洞',
         '升级至 jackson-databind 2.12.6+',
         'FIXED', '已升级至 2.15.0'

  UNION ALL
  -- OA: fastjson
  SELECT 'DEMO-BT-002', 'Fastjson 反序列化 RCE', 'high', 'fastjson', '1.2.78', 'OPEN',
         'CVE-2022-25845', 7.5, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'OPENSCAN-RULE-1101',
         'fastjson 1.x autotype 远程代码执行漏洞',
         '升级至 fastjson 2.x 或切换至 Jackson',
         'NOT_STARTED', NULL
  UNION ALL
  SELECT 'DEMO-BT-002', 'axios 命令注入漏洞', 'medium', 'axios', '0.21.1', 'OPEN',
         'CVE-2021-3749', 5.6, 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N', 'OPENSCAN-RULE-1102',
         'axios 合并对象时可触发原型污染',
         '升级至 axios 0.21.2+',
         'NOT_STARTED', NULL

  UNION ALL
  -- CRM: lodash + jsonwebtoken
  SELECT 'DEMO-BT-003', 'lodash 原型污染', 'high', 'lodash', '4.17.11', 'OPEN',
         'CVE-2020-8203', 7.4, 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L', 'OPENSCAN-RULE-1201',
         'lodash zipObjectDeep 原型污染漏洞',
         '升级至 lodash 4.17.19+',
         'NOT_STARTED', NULL
  UNION ALL
  SELECT 'DEMO-BT-003', 'jsonwebtoken 算法混淆攻击', 'critical', 'jsonwebtoken', '8.5.1', 'CONFIRMED',
         'CVE-2022-23529', 9.8, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'OPENSCAN-RULE-1202',
         'JWT 算法混淆（None），攻击者可伪造任意 token',
         '升级至 jsonwebtoken 9.0.0+，禁用 HS256',
         'EXPLOITABLE', '生产环境使用 RS256，仍需升级'

  UNION ALL
  -- 支付网关：大量 critical
  SELECT 'DEMO-BT-004', 'Apache Log4j2 RCE (Log4Shell)', 'critical', 'log4j-core', '2.15.0', 'OPEN',
         'CVE-2021-44228', 9.0, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'OPENSCAN-RULE-1301',
         'Log4j 2.15.0 仍可通过 JNDI 绕过，需 2.17.1+',
         '升级至 log4j-core 2.17.1+ 并移除 JNDI 相关配置',
         'NOT_STARTED', NULL
  UNION ALL
  SELECT 'DEMO-BT-004', 'Spring Framework 远程代码执行', 'critical', 'spring-core', '5.3.20', 'OPEN',
         'CVE-2022-22965', 9.8, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'OPENSCAN-RULE-1302',
         '支付网关核心依赖，直接 RCE 可导致资金风险',
         '升级至 Spring Framework 5.3.22+',
         'NOT_STARTED', NULL
  UNION ALL
  SELECT 'DEMO-BT-004', 'Go gRPC TLS 证书验证绕过', 'high', 'grpc-go', 'v1.45.0', 'OPEN',
         'CVE-2022-21724', 7.5, 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N', 'OPENSCAN-RULE-1303',
         'gRPC 客户端 TLS 证书校验可被绕过',
         '升级至 grpc-go v1.45.1+',
         'NOT_STARTED', NULL
  UNION ALL
  SELECT 'DEMO-BT-004', 'OpenSSL ASN.1 解析堆溢出', 'critical', 'openssl (system)', '1.1.1k', 'OPEN',
         'CVE-2022-3602', 9.8, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'OPENSCAN-RULE-1304',
         'X.509 证书解析可触发栈溢出',
         '升级系统 OpenSSL 至 1.1.1q+',
         'NOT_STARTED', NULL

  UNION ALL
  -- 数据中台：低风险
  SELECT 'DEMO-BT-005', 'Django SQL 注入（潜在）', 'medium', 'django', '3.2.13', 'OPEN',
         'CVE-2021-44420', 5.4, 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L', 'OPENSCAN-RULE-1401',
         'QuerySet.order_by() 中可被注入',
         '升级至 Django 3.2.15+',
         'NOT_STARTED', NULL
  UNION ALL
  SELECT 'DEMO-BT-005', 'cryptography CVE-2021-2384', 'medium', 'cryptography', '3.4.8', 'OPEN',
         'CVE-2021-2384', 5.9, 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L', 'OPENSCAN-RULE-1402',
         'RSA-OAEP padding oracle',
         '升级至 cryptography 3.4.7+',
         'NOT_STARTED', NULL
  UNION ALL
  SELECT 'DEMO-BT-005', 'numpy 原型污染', 'low', 'numpy', '1.21.2', 'OPEN',
         'CVE-2021-41495', 3.5, 'AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L', 'OPENSCAN-RULE-1403',
         '本地攻击向量，生产暴露风险低',
         '升级至 numpy 1.22.0+',
         'NOT_AFFECTED', '攻击向量仅限于本地 pickle 加载'

  UNION ALL
  -- 归档项目（历史 finding）
  SELECT 'DEMO-BT-006', 'Log4j 历史漏洞（已修复）', 'high', 'log4j-core', '2.14.0', 'FIXED',
         'CVE-2021-44228', 9.0, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'OPENSCAN-RULE-1501',
         '历史 Log4Shell 漏洞',
         '已升级至 2.17.0，验证通过',
         'FIXED', '项目已归档，不再维护'

  UNION ALL
  -- 演示租户
  SELECT 'DEMO-BT-008', 'Spring Boot Actuator 未授权访问', 'medium', 'spring-boot-starter', '2.7.0', 'OPEN',
         'CVE-2022-22947', 5.3, 'AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N', 'OPENSCAN-RULE-1601',
         'Actuator 端点未授权可访问 health/info/env',
         '配置 security 或关闭不必要的 actuator 端点',
         'NOT_STARTED', NULL
  UNION ALL
  SELECT 'DEMO-BT-008', 'Spring Boot Actuator RCE', 'critical', 'spring-boot-starter', '2.7.0', 'CONFIRMED',
         'CVE-2022-22965', 9.8, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'OPENSCAN-RULE-1602',
         'Actuator + Spring Framework 组合 RCE',
         '升级 Spring Framework 5.3.22+ 或禁用 Actuator',
         'EXPLOITABLE', '已在内网测试环境复现'
) t ON t.bt = st.business_task_id
WHERE NOT EXISTS (SELECT 1 FROM finding f WHERE f.scan_task_id = st.id AND f.title = t.title);

-- ──────────────────────────────────────────────────────────
-- 8. Finding 评审 / 复测
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO finding_review (finding_id, reviewer, status, comment)
SELECT f.id, '张三', 'ACCEPTED', '确认是 Log4Shell，立即排期修复'
FROM finding f WHERE f.title = 'Apache Log4j2 远程代码执行漏洞 (Log4Shell)' AND f.scan_task_id = 1;

INSERT IGNORE INTO finding_retest (finding_id, scan_task_id, status, comment)
SELECT f.id, NULL, 'PENDING', '下一次扫描安排复测'
FROM finding f WHERE f.title = 'Django SQL 注入（潜在）';

-- ──────────────────────────────────────────────────────────
-- 9. 报告 / SBOM
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO report (scan_task_id, business_task_id, name, format, object_key) VALUES
  (1, 'DEMO-BT-001', 'ERP 核心系统 - 扫描报告 v1', 'html', 'reports/erp-20260821.html'),
  (1, 'DEMO-BT-001', 'ERP 核心系统 - 扫描报告 v1', 'json', 'reports/erp-20260821.json'),
  (4, 'DEMO-BT-004', '支付网关 - 扫描报告',          'html', 'reports/paygw-20260824.html'),
  (5, 'DEMO-BT-005', '数据中台 - 扫描报告',          'html', 'reports/data-20260823.html'),
  (8, 'DEMO-BT-008', '演示-微服务集群 - 扫描报告',   'html', 'reports/demo-20260822.html'),
  (8, 'DEMO-BT-008', '演示-微服务集群 - 扫描报告',   'json', 'reports/demo-20260822.json');

INSERT IGNORE INTO sbom_record (scan_task_id, project_id, format, object_key) VALUES
  (1, 1, 'cyclonedx', 'sboms/erp-20260821.cdx.json'),
  (4, 4, 'cyclonedx', 'sboms/paygw-20260824.cdx.json'),
  (5, 5, 'cyclonedx', 'sboms/data-20260823.cdx.json'),
  (8, 7, 'cyclonedx', 'sboms/demo-20260822.cdx.json');

-- ──────────────────────────────────────────────────────────
-- 10. 许可证策略
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO license_policy
  (tenant_id, license_id, action, obligation, note, updated_by)
VALUES
  (1, 'GPL-2.0',         'DENY',  '必须重新发布相同许可证，禁止嵌入闭源产品', '合规红线：支付网关禁止使用 GPL 组件', 'admin'),
  (1, 'AGPL-3.0',        'DENY',  '必须开源使用方全部代码', '合规红线：禁止在任何内部闭源项目中使用', 'admin'),
  (1, 'LGPL-3.0',        'REVIEW', '动态链接可豁免，但需保留原始库许可声明', '需法务复审', 'admin'),
  (1, 'MIT',             'ALLOW',  '无限制，保留版权声明即可', '', 'admin'),
  (1, 'Apache-2.0',      'ALLOW',  '保留 NOTICE 文件与版权声明即可', '', 'admin'),
  (1, 'BSD-3-Clause',    'ALLOW',  '无限制', '', 'admin'),
  (1, 'MPL-2.0',         'REVIEW', '修改后的文件仍需 MPL 许可', '需法务复审', 'admin'),
  (1, '*',               'REVIEW', '默认策略：未声明许可证的组件一律人工评审', '兜底规则', 'admin'),
  (2, 'Apache-2.0',      'ALLOW',  '', '', 'demo'),
  (2, 'MIT',             'ALLOW',  '', '', 'demo'),
  (2, 'GPL-2.0',         'REVIEW', '', '', 'demo');

-- ──────────────────────────────────────────────────────────
-- 11. 系统设置（KV）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO system_setting (setting_key, setting_value) VALUES
  ('scan.default_timeout',    '300'),
  ('scan.max_parallel',       '4'),
  ('audit.log_enabled',       'true'),
  ('report.default_template', 'evaluation'),
  ('api.rate_limit_per_min',  '120');

-- ──────────────────────────────────────────────────────────
-- 12. 审计日志
-- ──────────────────────────────────────────────────────────
INSERT INTO audit_log (actor, action, target_type, target_id, detail_json, created_at) VALUES
  ('admin', 'LOGIN', 'user', 'admin',            CAST('{"ip":"192.168.1.100"}' AS JSON), DATE_SUB(NOW(), INTERVAL 2 DAY)),
  ('admin', 'SCAN_CREATE', 'scan_task', 'DEMO-BT-004', CAST('{"project":"支付网关"}' AS JSON), DATE_SUB(NOW(), INTERVAL 3 DAY)),
  ('admin', 'FINDING_CONFIRM', 'finding', 'DEMO-F-01',  CAST('{"title":"Spring4Shell"}' AS JSON), DATE_SUB(NOW(), INTERVAL 4 DAY)),
  ('admin', 'REPORT_GENERATE', 'report', 'DEMO-R-01',   CAST('{"format":"html"}' AS JSON),      DATE_SUB(NOW(), INTERVAL 3 DAY)),
  ('admin', 'LICENSE_POLICY_CREATE', 'license_policy', 'DEMO-LP-01', CAST('{"license":"GPL-2.0","action":"DENY"}' AS JSON), DATE_SUB(NOW(), INTERVAL 1 DAY)),
  ('张三',  'LOGIN', 'user', 'zhangsan',          CAST('{"ip":"192.168.1.101"}' AS JSON), DATE_SUB(NOW(), INTERVAL 5 DAY)),
  ('张三',  'FINDING_REVIEW', 'finding', 'DEMO-F-02',  CAST('{"decision":"ACCEPTED"}' AS JSON), DATE_SUB(NOW(), INTERVAL 4 DAY))
ON DUPLICATE KEY UPDATE detail_json = VALUES(detail_json);

-- ──────────────────────────────────────────────────────────
-- 13. 组件依赖节点 + 边（演示微服务拓扑）
-- ──────────────────────────────────────────────────────────
-- 用 MD5 哈希来填唯一键占位（真实值由 Python 计算）；此处只做节点/边展示
INSERT IGNORE INTO component_node
  (tenant_id, project_id, scan_task_id, node_ref, node_hash, name, version, ecosystem, source) VALUES
  (2, 7, 8, 'bom-application', MD5('bom-application'), 'demo-mc-application',  '1.0.0', 'maven',  'sca'),
  (2, 7, 8, 'bom-api-gateway', MD5('bom-api-gateway'),   'demo-mc-gateway',       '1.0.0', 'maven',  'sca'),
  (2, 7, 8, 'bom-user-service', MD5('bom-user-service'), 'demo-mc-user',          '1.0.0', 'maven',  'sca'),
  (2, 7, 8, 'bom-order-service', MD5('bom-order-service'), 'demo-mc-order',        '1.0.0', 'maven',  'sca'),
  (2, 7, 8, 'bom-spring-boot-starter', MD5('bom-spring-boot-starter'), 'spring-boot-starter', '2.7.0', 'maven', 'sca'),
  (2, 7, 8, 'bom-spring-core', MD5('bom-spring-core'),   'spring-core',           '5.3.20', 'maven',  'sca'),
  (2, 7, 8, 'bom-log4j-core', MD5('bom-log4j-core'),     'log4j-core',            '2.17.0', 'maven',  'sca'),
  (2, 7, 8, 'bom-nacos-client', MD5('bom-nacos-client'), 'nacos-client',          '2.1.0',  'maven',  'sca'),
  (2, 7, 8, 'bom-redis-client', MD5('bom-redis-client'), 'spring-boot-data-redis','2.7.0',  'maven',  'sca'),
  (2, 7, 8, 'bom-mysql-client', MD5('bom-mysql-client'), 'mysql-connector',       '8.0.28', 'maven',  'sca');

INSERT IGNORE INTO component_edge
  (tenant_id, project_id, scan_task_id, from_ref, to_ref, from_hash, to_hash) VALUES
  -- 应用 → 网关 → user/order
  (2, 7, 8, 'bom-application',  'bom-api-gateway',     MD5('bom-application'),  MD5('bom-api-gateway')),
  (2, 7, 8, 'bom-api-gateway',  'bom-user-service',    MD5('bom-api-gateway'),  MD5('bom-user-service')),
  (2, 7, 8, 'bom-api-gateway',  'bom-order-service',   MD5('bom-api-gateway'),  MD5('bom-order-service')),
  (2, 7, 8, 'bom-api-gateway',  'bom-spring-boot-starter', MD5('bom-api-gateway'), MD5('bom-spring-boot-starter')),
  (2, 7, 8, 'bom-user-service', 'bom-spring-boot-starter', MD5('bom-user-service'), MD5('bom-spring-boot-starter')),
  (2, 7, 8, 'bom-order-service','bom-spring-boot-starter', MD5('bom-order-service'), MD5('bom-spring-boot-starter')),
  -- starter → spring-core + log4j
  (2, 7, 8, 'bom-spring-boot-starter', 'bom-spring-core',  MD5('bom-spring-boot-starter'), MD5('bom-spring-core')),
  (2, 7, 8, 'bom-spring-boot-starter', 'bom-log4j-core',   MD5('bom-spring-boot-starter'), MD5('bom-log4j-core')),
  -- 各服务各自依赖 Nacos/Redis/MySQL
  (2, 7, 8, 'bom-user-service', 'bom-nacos-client',   MD5('bom-user-service'),   MD5('bom-nacos-client')),
  (2, 7, 8, 'bom-user-service', 'bom-redis-client',   MD5('bom-user-service'),   MD5('bom-redis-client')),
  (2, 7, 8, 'bom-order-service','bom-mysql-client',    MD5('bom-order-service'),  MD5('bom-mysql-client')),
  (2, 7, 8, 'bom-order-service','bom-redis-client',    MD5('bom-order-service'),  MD5('bom-redis-client'));

-- ──────────────────────────────────────────────────────────
-- 14. AI Copilot 对话（演示租户）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO copilot_conversation
  (id, tenant_id, user_id, username, title, page, resource_type, resource_id,
   message_count, expires_at, created_at)
VALUES
  (1, 2, 1, 'demo', 'ERP Log4j 修复方案', '/risk-center', 'finding', 'DEMO-F-01', 4,
   DATE_ADD(NOW(), INTERVAL 30 DAY), DATE_SUB(NOW(), INTERVAL 2 DAY)),
  (2, 2, 1, 'demo', '支付网关 Spring4Shell 影响分析', '/risk-center', 'finding', 'DEMO-F-03', 2,
   DATE_ADD(NOW(), INTERVAL 30 DAY), DATE_SUB(NOW(), INTERVAL 1 DAY));

INSERT IGNORE INTO copilot_message (conversation_id, role, content) VALUES
  (1, 'user',      '这个 Log4Shell 漏洞我们需要怎么修复？'),
  (1, 'assistant', '**修复方案**：\n\n1. 升级 log4j-core 至 2.17.1+（最新稳定版）\n2. 在 JVM 启动参数中添加 `-Dlog4j2.formatMsgNoLookups=true` 作为缓解\n3. 检查是否存在自定义 JNDI 查找\n\n建议立即执行方案 1，方案 2 作为临时缓解。'),
  (1, 'user',      '升级过程中需要注意什么？'),
  (1, 'assistant', '注意事项：\n- 2.17.x 需要 Java 8+，请确认运行时版本\n- 2.x 与 3.x API 有小改动，检查 log4j2.xml 配置文件兼容性\n- 建议在测试环境先行验证'),
  (2, 'user',      'Spring4Shell 在我们的支付网关中是否可利用？'),
  (2, 'assistant', '**VEX 判定：EXPLOITABLE**\n\n- 依赖版本 spring-core 5.3.20\n- 我们使用 Tomcat + WAR 部署（满足攻击前置条件）\n- 该漏洞 CVSS 9.8，建议 72 小时内修复\n- 修复方案：升级 Spring Framework 5.3.22+ 或禁用 spring-webmvc');

-- ──────────────────────────────────────────────────────────
-- 15. AI 修复草稿
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO remediation_draft
  (tenant_id, user_id, username, finding_id, project_id, component, severity, title,
   content, status, source, model, prompt_version, finding_updated_at,
   reviewed_by, reviewed_at, review_comment)
SELECT 2, 1, 'demo', f.id, st.project_id, f.component_name, f.severity, f.title,
  CONCAT('## 修复建议：', f.title, '\n\n',
         '**CVE**: ', f.raw_json->>'$.cve_id', '\n',
         '**CVSS**: ', f.raw_json->>'$.cvss_score', '\n\n',
         '### 推荐方案\n', f.raw_json->>'$.suggestion', '\n\n',
         '### 代码变更要点\n',
         '- pom.xml 中升级依赖版本\n',
         '- 回归测试：集成测试 + 安全扫描\n',
         '- 灰度发布'),
  'PENDING_REVIEW', 'LLM', 'deepseek-chat', 'v3',
  f.created_at,
  NULL, NULL, NULL
FROM finding f
JOIN scan_task st ON f.scan_task_id = st.id
WHERE st.business_task_id = 'DEMO-BT-008'
  AND f.severity = 'critical'
LIMIT 1;

-- ═══════════════════════════════════════════════════════════
-- 以下为演示扩展数据（PART-16~28，全部挂 default 租户 tid=1，
-- 管理员登录即可完整查看；幂等，可重复执行）
-- ═══════════════════════════════════════════════════════════

-- ──────────────────────────────────────────────────────────
-- 16. 扩展项目（8-12，default 租户）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO project
  (id, tenant_id, workspace_id, name, code, supplier_name, owner, status, description)
VALUES
  (8,  1, 1, '移动端 App',           'DEMO-APP',   '北京云供应链科技有限公司',      '周九',  'ACTIVE',   'Android/iOS 混合开发，上架应用市场'),
  (9,  1, 2, '电商平台',             'DEMO-ECOMM', '杭州电商技术有限公司',          '吴十',  'ACTIVE',   '高价值目标：Java + Node.js + Go 微服务'),
  (10, 1, 2, '消息中间件平台',       'DEMO-MQ',    '深圳基础软件公司',              '郑十一', 'ACTIVE',   '自研消息中间件，支撑全集团异步通信'),
  (11, 1, 3, '日志审计系统',         'DEMO-LOG',   '成都大数据技术公司',            '钱七',  'ACTIVE',   'ELK 技术栈，收集全集团日志'),
  (12, 1, 3, 'API 网关',            'DEMO-APIGW', '杭州支付技术有限公司',          '赵六',  'ACTIVE',   '统一入口网关，Go 语言实现');

-- ──────────────────────────────────────────────────────────
-- 17. 扩展供应商（7-10）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO supplier (id, name, code, contact, status) VALUES
  (7,  'Eclipse Foundation',  'SUP-ECLIPSE', 'license@eclipse.org', 'ACTIVE'),
  (8,  'The Go Authors',      'SUP-GO',      'security@golang.org', 'ACTIVE'),
  (9,  'Rust Foundation',     'SUP-RUST',    'security@rust-lang.org', 'ACTIVE'),
  (10, 'Oracle Corporation',  'SUP-ORACLE',  'security@oracle.com', 'ACTIVE');

-- ──────────────────────────────────────────────────────────
-- 18. 扩展资产（8-12 号项目，各 6 个组件覆盖新生态）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO asset
  (project_id, name, version, ecosystem, purl, license)
VALUES
  -- 移动端 App
  (8, 'okhttp3',            '4.9.3',   'maven',   'pkg:maven/com.squareup.okhttp3/okhttp@4.9.3',        'Apache-2.0'),
  (8, 'retrofit2',          '2.9.0',   'maven',   'pkg:maven/com.squareup.retrofit2/retrofit@2.9.0',    'Apache-2.0'),
  (8, 'gson',               '2.8.9',   'maven',   'pkg:maven/com.google.code.gson/gson@2.8.9',          'Apache-2.0'),
  (8, 'exoplayer',          '2.18.1',  'maven',   'pkg:maven/com.google.android.exoplayer/exoplayer@2.18.1', 'Apache-2.0'),
  (8, 'com.android.support','28.0.0',  'maven',   'pkg:maven/com.android.support/support-compat@28.0.0', 'Apache-2.0'),
  (8, 'react-native',       '0.70.0',  'npm',     'pkg:npm/react-native@0.70.0',                       'MIT'),
  -- 电商平台
  (9, 'netty-handler',      '4.1.86',  'maven',   'pkg:maven/io.netty/netty-handler@4.1.86',            'Apache-2.0'),
  (9, 'spring-boot-starter-web','2.6.6','maven',  'pkg:maven/org.springframework.boot/spring-boot-starter-web@2.6.6', 'Apache-2.0'),
  (9, 'react',              '17.0.2',  'npm',     'pkg:npm/react@17.0.2',                              'MIT'),
  (9, 'next',               '12.1.0',  'npm',     'pkg:npm/next@12.1.0',                               'MIT'),
  (9, 'lettuce-core',       '6.1.6',   'maven',   'pkg:maven/io.lettuce/lettuce-core@6.1.6',            'Apache-2.0'),
  (9, 'kafka-clients',      '3.1.0',   'maven',   'pkg:maven/org.apache.kafka/kafka-clients@3.1.0',     'Apache-2.0'),
  -- 消息中间件
  (10, 'rocketmq-client',   '4.9.3',   'maven',   'pkg:maven/org.apache.rocketmq/rocketmq-client@4.9.3','Apache-2.0'),
  (10, 'paho.mqtt.client',  '1.3.10',  'pypi',    'pkg:pypi/paho-mqtt@1.3.10',                         'EPL-2.0'),
  (10, 'gopsutil',          '3.22.8',  'golang',  'pkg:golang/github.com/shirou/gopsutil@v3.22.8',      'BSD-3-Clause'),
  (10, 'zero-mq',           '4.3.4',   'golang',  'pkg:golang/github.com/zeromq/goczmq@4.3.4',         'MPL-2.0'),
  (10, 'nats.go',           '1.15.0',  'golang',  'pkg:golang/github.com/nats-io/nats.go@v1.15.0',     'Apache-2.0'),
  (10, 'etcd-go-client',    '3.5.4',   'golang',  'pkg:golang/go.etcd.io/etcd/client/v3@v3.5.4',       'Apache-2.0'),
  -- 日志审计
  (11, 'elasticsearch',     '7.17.3',  'maven',   'pkg:maven/org.elasticsearch/elasticsearch@7.17.3',  'Elastic-2.0'),
  (11, 'logstash',          '7.17.3',  'maven',   'pkg:maven/org.logstash/logstash-core@7.17.3',       'Elastic-2.0'),
  (11, 'filebeat',          '7.17.3',  'maven',   'pkg:maven/co.elastic.beats/filebeat@7.17.3',        'Elastic-2.0'),
  (11, 'flink',             '1.15.0',  'maven',   'pkg:maven/org.apache.flink/flink-core@1.15.0',      'Apache-2.0'),
  (11, 'kafka-streams',     '3.1.0',   'maven',   'pkg:maven/org.apache.kafka/kafka-streams@3.1.0',    'Apache-2.0'),
  (11, 'clickhouse-jdbc',   '0.3.2',   'maven',   'pkg:maven/com.clickhouse/clickhouse-jdbc@0.3.2',    'Apache-2.0'),
  -- API 网关
  (12, 'go-gin',            '1.8.1',   'golang',  'pkg:golang/github.com/gin-gonic/gin@v1.8.1',        'MIT'),
  (12, 'echo',              '4.9.0',   'golang',  'pkg:golang/github.com/labstack/echo/v4@v4.9.0',      'MIT'),
  (12, 'jwt-go',            '3.2.2',   'golang',  'pkg:golang/github.com/dgrijalva/jwt-go@v3.2.2',      'MIT'),
  (12, 'x-crypto',          '0.0.0',   'golang',  'pkg:golang/golang.org/x/crypto@v0.0.0-20220622213112', 'BSD-3-Clause'),
  (12, 'certifi',           '2021.10.8','pypi',   'pkg:pypi/certifi@2021.10.8',                        'MPL-2.0'),
  (12, 'ua-parser-js',      '0.7.31',  'npm',     'pkg:npm/ua-parser-js@0.7.31',                       'MIT');

-- ──────────────────────────────────────────────────────────
-- 19. 扩展扫描任务（9-18，覆盖完成/运行/失败 + 历史时间线）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO scan_task
  (id, tenant_id, project_id, business_task_id, project_name, scanner_task_id,
   input_object_key, output_prefix, source_object_name, formats_json,
   status, progress, summary_json, result_object_key, report_object_keys_json, error_message,
   created_at, updated_at)
VALUES
  (9,  1, 8,  'DEMO-BT-009', '移动端 App',     'scanner-009',
   'artifacts/app/source.tar.gz', 'artifacts/app/20260919', 'source.tar.gz', '["html","json","cyclonedx"]',
   'COMPLETED', 100,
   CAST('{"overall_score":71.0,"total_findings":11,"by_severity":{"critical":2,"high":4,"medium":3,"low":2},"reachable":true,"engines":["opensca","trivy"]}' AS JSON),
   'results/app-20260919.json', CAST('["reports/app-20260919.html","reports/app-20260919.pdf"]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 2 DAY), DATE_SUB(NOW(), INTERVAL 2 DAY)),
  (10, 1, 8,  'DEMO-BT-010', '移动端 App',     'scanner-010',
   'artifacts/app/source-v2.tar.gz', 'artifacts/app/20260921', 'source-v2.tar.gz', '["html","json"]',
   'RUNNING', 45, CAST('{"overall_score":null,"total_findings":null}' AS JSON), '', CAST('[]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 2 HOUR), DATE_SUB(NOW(), INTERVAL 1 HOUR)),
  (11, 1, 9,  'DEMO-BT-011', '电商平台',       'scanner-011',
   'artifacts/ecomm/source.tar.gz', 'artifacts/ecomm/20260920', 'source.tar.gz', '["html","json","cyclonedx","pdf"]',
   'COMPLETED', 100,
   CAST('{"overall_score":88.4,"total_findings":19,"by_severity":{"critical":6,"high":8,"medium":4,"low":1},"reachable":true,"engines":["opensca","trivy","semgrep","osv-scanner"]}' AS JSON),
   'results/ecomm-20260920.json', CAST('["reports/ecomm-20260920.html","reports/ecomm-20260920.pdf","reports/ecomm-20260920.json"]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 1 DAY), DATE_SUB(NOW(), INTERVAL 1 DAY)),
  (12, 1, 9,  'DEMO-BT-012', '电商平台',       'scanner-012',
   'artifacts/ecomm/source.tar.gz', 'artifacts/ecomm/20260909', 'source.tar.gz', '["html","json"]',
   'COMPLETED', 100,
   CAST('{"overall_score":81.2,"total_findings":16,"by_severity":{"critical":4,"high":7,"medium":4,"low":1},"reachable":true,"engines":["opensca","trivy"]}' AS JSON),
   'results/ecomm-20260909.json', CAST('["reports/ecomm-20260909.html"]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 12 DAY), DATE_SUB(NOW(), INTERVAL 12 DAY)),
  (13, 1, 9,  'DEMO-BT-013', '电商平台',       'scanner-013',
   'artifacts/ecomm/source.tar.gz', 'artifacts/ecomm/20260917', 'source.tar.gz', '["html","json"]',
   'FAILED', 40, CAST('{}' AS JSON), '', CAST('[]' AS JSON), 'Semgrep 引擎依赖安装失败（磁盘空间不足）',
   DATE_SUB(NOW(), INTERVAL 4 DAY), DATE_SUB(NOW(), INTERVAL 4 DAY)),
  (14, 1, 10, 'DEMO-BT-014', '消息中间件平台', 'scanner-014',
   'artifacts/mq/source.tar.gz', 'artifacts/mq/20260918', 'source.tar.gz', '["html","json","cyclonedx"]',
   'COMPLETED', 100,
   CAST('{"overall_score":66.5,"total_findings":9,"by_severity":{"critical":1,"high":3,"medium":3,"low":2},"reachable":false,"engines":["opensca","semgrep"]}' AS JSON),
   'results/mq-20260918.json', CAST('["reports/mq-20260918.html"]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 3 DAY), DATE_SUB(NOW(), INTERVAL 3 DAY)),
  (15, 1, 11, 'DEMO-BT-015', '日志审计系统',   'scanner-015',
   'artifacts/log/source.tar.gz', 'artifacts/log/20260916', 'source.tar.gz', '["html","json"]',
   'COMPLETED', 100,
   CAST('{"overall_score":35.2,"total_findings":5,"by_severity":{"critical":1,"high":1,"medium":2,"low":1},"reachable":false,"engines":["opensca","semgrep"]}' AS JSON),
   'results/log-20260916.json', CAST('["reports/log-20260916.html"]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 5 DAY), DATE_SUB(NOW(), INTERVAL 5 DAY)),
  (16, 1, 11, 'DEMO-BT-016', '日志审计系统',   'scanner-016',
   'artifacts/log/source.tar.gz', 'artifacts/log/20260901', 'source.tar.gz', '["html","json"]',
   'COMPLETED', 100,
   CAST('{"overall_score":42.0,"total_findings":6,"by_severity":{"critical":1,"high":2,"medium":2,"low":1},"reachable":false,"engines":["opensca"]}' AS JSON),
   'results/log-20260901.json', CAST('["reports/log-20260901.html"]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 20 DAY), DATE_SUB(NOW(), INTERVAL 20 DAY)),
  (17, 1, 12, 'DEMO-BT-017', 'API 网关',       'scanner-017',
   'artifacts/apigw/source.tar.gz', 'artifacts/apigw/20260915', 'source.tar.gz', '["html","json","cyclonedx"]',
   'COMPLETED', 100,
   CAST('{"overall_score":58.7,"total_findings":7,"by_severity":{"critical":1,"high":2,"medium":3,"low":1},"reachable":true,"engines":["opensca","semgrep"]}' AS JSON),
   'results/apigw-20260915.json', CAST('["reports/apigw-20260915.html"]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 6 DAY), DATE_SUB(NOW(), INTERVAL 6 DAY)),
  (18, 1, 1,  'DEMO-BT-018', 'ERP 核心系统',   'scanner-018',
   'artifacts/erp/source.tar.gz', 'artifacts/erp/20260822', 'source.tar.gz', '["html","json"]',
   'COMPLETED', 100,
   CAST('{"overall_score":52.0,"total_findings":7,"by_severity":{"critical":2,"high":3,"medium":1,"low":1},"reachable":true,"engines":["opensca"]}' AS JSON),
   'results/erp-20260822.json', CAST('["reports/erp-20260822.html"]' AS JSON), NULL,
   DATE_SUB(NOW(), INTERVAL 30 DAY), DATE_SUB(NOW(), INTERVAL 30 DAY));

-- ──────────────────────────────────────────────────────────
-- 20. 扩展扫描结果（与 9/11/12/14/15/16/17/18 对应）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO scan_result
  (scan_task_id, business_task_id, overall_score, overall_level,
   total_components, total_findings, summary_json)
SELECT id, business_task_id,
  CASE business_task_id
    WHEN 'DEMO-BT-009' THEN 71.0  WHEN 'DEMO-BT-011' THEN 88.4
    WHEN 'DEMO-BT-012' THEN 81.2  WHEN 'DEMO-BT-014' THEN 66.5
    WHEN 'DEMO-BT-015' THEN 35.2  WHEN 'DEMO-BT-016' THEN 42.0
    WHEN 'DEMO-BT-017' THEN 58.7  WHEN 'DEMO-BT-018' THEN 52.0
    ELSE NULL END,
  CASE business_task_id
    WHEN 'DEMO-BT-009' THEN 'HIGH'    WHEN 'DEMO-BT-011' THEN 'CRITICAL'
    WHEN 'DEMO-BT-012' THEN 'HIGH'    WHEN 'DEMO-BT-014' THEN 'MEDIUM'
    WHEN 'DEMO-BT-015' THEN 'LOW'     WHEN 'DEMO-BT-016' THEN 'MEDIUM'
    WHEN 'DEMO-BT-017' THEN 'MEDIUM'  WHEN 'DEMO-BT-018' THEN 'MEDIUM'
    ELSE '' END,
  CASE business_task_id
    WHEN 'DEMO-BT-009' THEN 34  WHEN 'DEMO-BT-011' THEN 168
    WHEN 'DEMO-BT-012' THEN 152 WHEN 'DEMO-BT-014' THEN 78
    WHEN 'DEMO-BT-015' THEN 45  WHEN 'DEMO-BT-016' THEN 41
    WHEN 'DEMO-BT-017' THEN 56  WHEN 'DEMO-BT-018' THEN 148
    ELSE 0 END,
  CASE business_task_id
    WHEN 'DEMO-BT-009' THEN 11  WHEN 'DEMO-BT-011' THEN 19
    WHEN 'DEMO-BT-012' THEN 16  WHEN 'DEMO-BT-014' THEN 9
    WHEN 'DEMO-BT-015' THEN 5   WHEN 'DEMO-BT-016' THEN 6
    WHEN 'DEMO-BT-017' THEN 7   WHEN 'DEMO-BT-018' THEN 7
    ELSE 0 END,
  summary_json
FROM scan_task
WHERE business_task_id IN ('DEMO-BT-009','DEMO-BT-011','DEMO-BT-012','DEMO-BT-014','DEMO-BT-015','DEMO-BT-016','DEMO-BT-017','DEMO-BT-018')
  AND NOT EXISTS (SELECT 1 FROM scan_result r WHERE r.business_task_id = scan_task.business_task_id);

-- ──────────────────────────────────────────────────────────
-- 21. 扩展漏洞发现（挂 9-18 任务；覆盖多引擎/多状态/多 VEX/恶意包/许可证/SAST 类型）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO finding
  (scan_task_id, project_id, title, severity, component_name, component_version,
   status, raw_json, vex_status, vex_justification,
   vex_updated_by, vex_updated_at, created_at)
VALUES
  -- 移动端 App (task 9)
  (9, 8, 'okhttp3 TLS 证书校验绕过', 'high', 'okhttp3', '4.9.3', 'OPEN',
   CAST('{"cve_id":"CVE-2021-0341","cvss_score":7.4,"cvss_vector":"AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N","rule_id":"OPENSCAN-RULE-2001","description":"TLS 握手时未严格校验证书主机名","suggestion":"升级 okhttp 至 4.9.4+（Android 端同步升级 CertificatePinner）","engine":"opensca","fix_version":"4.9.4"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 2 DAY)),
  (9, 8, 'gson 反序列化不安全类型', 'high', 'gson', '2.8.9', 'CONFIRMED',
   CAST('{"cve_id":"CVE-2022-25647","cvss_score":7.5,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","rule_id":"OPENSCAN-RULE-2002","description":"fromJson 解析不可信数据时存在攻击面","suggestion":"升级 gson 至 2.9.0+，并对反序列化类做白名单校验","engine":"trivy","fix_version":"2.9.0"}' AS JSON),
   'EXPLOITABLE', 'App 存在多处解析服务端下发的 JSON', 'admin', DATE_SUB(NOW(), INTERVAL 1 DAY), DATE_SUB(NOW(), INTERVAL 2 DAY)),
  (9, 8, 'ExoPlayer 解析整数溢出', 'high', 'exoplayer', '2.18.1', 'OPEN',
   CAST('{"cve_id":"CVE-2022-39245","cvss_score":8.1,"cvss_vector":"AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H","rule_id":"OPENSCAN-RULE-2003","description":"解析恶意媒体文件触发堆溢出","suggestion":"升级 exoplayer 至 2.18.2+ 或迁移 media3","engine":"trivy","fix_version":"2.18.2"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 2 DAY)),
  (9, 8, 'Android Support 库已停止维护', 'medium', 'com.android.support', '28.0.0', 'OPEN',
   CAST('{"rule_id":"OPENSCAN-RULE-2004","description":"com.android.support 已于 2020 年停止维护，不再接收安全补丁","suggestion":"迁移至 AndroidX","type":"deprecated","engine":"opensca"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 2 DAY)),
  (9, 8, 'react-native 版本未固定', 'low', 'react-native', '0.70.0', 'OPEN',
   CAST('{"rule_id":"OPENSCAN-RULE-2005","description":"使用预发布/浮动版本，依赖解析结果不可复现","suggestion":"固定精确版本并提交 package-lock.json","type":"version-policy","engine":"opensca"}' AS JSON),
   'NOT_AFFECTED', '版本策略项，不构成可利用漏洞', 'admin', DATE_SUB(NOW(), INTERVAL 1 DAY), DATE_SUB(NOW(), INTERVAL 2 DAY)),
  -- 电商平台 (task 11)
  (11, 9, 'Netty 请求走私与信息泄露', 'medium', 'netty-handler', '4.1.86', 'OPEN',
   CAST('{"cve_id":"CVE-2021-21290","cvss_score":5.9,"cvss_vector":"AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N","rule_id":"OPENSCAN-RULE-2101","description":"netty 日志填充存在信息泄露，可触发反序列化","suggestion":"升级 netty 至 4.1.59+ 或 4.0.56+，并关闭默认日志填充","engine":"trivy","fix_version":"4.1.59"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 1 DAY)),
  (11, 9, 'Spring 表达式注入 SpEL RCE', 'critical', 'spring-boot-starter-web', '2.6.6', 'CONFIRMED',
   CAST('{"cve_id":"CVE-2022-22950","cvss_score":9.8,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","rule_id":"OPENSCAN-RULE-2102","description":"spel 表达式求值未过滤导致 RCE，直接影响商品下单链路","suggestion":"升级 spring-expression 至 5.3.17+ / 5.2.21+，禁止对未信任输入求值","engine":"trivy","reachable":true,"fix_version":"5.3.17"}' AS JSON),
   'EXPLOITABLE', '已确认在优惠券模板 SPEL 求值处可触发', 'admin', DATE_SUB(NOW(), INTERVAL 1 DAY), DATE_SUB(NOW(), INTERVAL 1 DAY)),
  (11, 9, 'Kafka 客户端 Protobuf RCE', 'high', 'kafka-clients', '3.1.0', 'OPEN',
   CAST('{"cve_id":"CVE-2022-34917","cvss_score":9.8,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","rule_id":"OPENSCAN-RULE-2103","description":"kafka 依赖的 protobuf 存在反序列化 RCE","suggestion":"升级 kafka-clients 至 3.1.1+","engine":"trivy","fix_version":"3.1.1"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 1 DAY)),
  (11, 9, 'Next.js SSRF 中间件绕过', 'critical', 'next', '12.1.0', 'REMEDITING',
   CAST('{"cve_id":"CVE-2022-23649","cvss_score":9.8,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","rule_id":"OPENSCAN-RULE-2104","description":"next/image 代理任意 URL，攻击者可 SSRF 内网","suggestion":"升级 next 至 12.1.1+，配置 images.remotePatterns 白名单","engine":"opensca","fix_version":"12.1.1"}' AS JSON),
   'EXPLOITABLE', '已排期本周灰度修复', '张三', DATE_SUB(NOW(), INTERVAL 1 DAY), DATE_SUB(NOW(), INTERVAL 1 DAY)),
  (11, 9, 'Lettuce Redis 命令注入', 'high', 'lettuce-core', '6.1.6', 'OPEN',
   CAST('{"cve_id":"CVE-2021-40523","cvss_score":7.5,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","rule_id":"OPENSCAN-RULE-2105","description":"拦截器可注入任意 Redis 命令","suggestion":"升级 lettuce 至 6.1.8+","engine":"opensca","fix_version":"6.1.8"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 1 DAY)),
  (11, 9, 'ua-parser-js 供应链投毒', 'critical', 'ua-parser-js', '0.7.31', 'OPEN',
   CAST('{"rule_id":"OPENSCAN-RULE-2106","description":"0.7.31 版本被作者器内植入挖矿/窃密恶意代码，开源生态重大投毒事件","suggestion":"立即升级至 0.7.33+；审计历史依赖锁定；检查是否有发包动作","type":"malicious","engine":"opensca"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 1 DAY)),
  -- 电商历史 (task 12)
  (12, 9, 'Spring4Shell 漏洞（历史已修复）', 'critical', 'spring-boot-starter-web', '2.6.6', 'FIXED',
   CAST('{"cve_id":"CVE-2022-22965","cvss_score":9.8,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","rule_id":"OPENSCAN-RULE-2201","description":"历史扫描发现并已修复","suggestion":"验证升级前后依赖树一致","engine":"opensca"}' AS JSON),
   'FIXED', '已升级 5.3.22，重扫验证通过', 'admin', DATE_SUB(NOW(), INTERVAL 10 DAY), DATE_SUB(NOW(), INTERVAL 12 DAY)),
  (12, 9, 'Log4Shell 漏洞（历史已修复）', 'critical', 'log4j-core', '2.17.0', 'FIXED',
   CAST('{"cve_id":"CVE-2021-44228","cvss_score":10.0,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","rule_id":"OPENSCAN-RULE-2202","description":"历史 Log4Shell，已升级修复","suggestion":"无","engine":"opensca"}' AS JSON),
   'FIXED', '已升级 2.17.1 并移除 JNDI 依赖', 'admin', DATE_SUB(NOW(), INTERVAL 10 DAY), DATE_SUB(NOW(), INTERVAL 12 DAY)),
  (12, 9, 'fastjson 反序列化（误报关闭）', 'high', 'fastjson', '1.2.83', 'CLOSED',
   CAST('{"cve_id":"CVE-2022-25845","cvss_score":7.5,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","rule_id":"OPENSCAN-RULE-2203","description":"fastjson 版本已修复，经人工复核该条为引擎误报","suggestion":"无","engine":"opensca"}' AS JSON),
   'FALSE_POSITIVE', '版本链已包含修复补丁，复核后关闭', '张三', DATE_SUB(NOW(), INTERVAL 10 DAY), DATE_SUB(NOW(), INTERVAL 12 DAY)),
  (12, 9, 'Jackson 反序列化（历史已修复）', 'high', 'jackson-databind', '2.13.4', 'FIXED',
   CAST('{"cve_id":"CVE-2021-46877","cvss_score":7.5,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","rule_id":"OPENSCAN-RULE-2204","description":"polymorphic deserialization 风险","suggestion":"无","engine":"trivy"}' AS JSON),
   'FIXED', '已升级 2.13.4.1，重扫通过', 'admin', DATE_SUB(NOW(), INTERVAL 10 DAY), DATE_SUB(NOW(), INTERVAL 12 DAY)),
  -- 消息中间件 (task 14)
  (14, 10, 'gopsutil 命令注入 RCE', 'high', 'gopsutil', '3.22.8', 'OPEN',
   CAST('{"cve_id":"CVE-2022-21698","cvss_score":8.8,"cvss_vector":"AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H","rule_id":"OPENSCAN-RULE-2301","description":"gopsutil 磁盘信息处理触发命令注入","suggestion":"升级 gopsutil 至 v3.22.9+","engine":"trivy","fix_version":"3.22.9"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 3 DAY)),
  (14, 10, 'Paho-MQTT 认证绕过', 'medium', 'paho.mqtt.client', '1.3.10', 'OPEN',
   CAST('{"cve_id":"CVE-2018-12546","cvss_score":6.5,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N","rule_id":"OPENSCAN-RULE-2302","description":"MQTT 连接未强制校验 client cert","suggestion":"升级 paho-mqtt 至 1.5.0+ 并启用双向 TLS","engine":"opensca","fix_version":"1.5.0"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 3 DAY)),
  (14, 10, '弱加密算法使用（AES/ECB）', 'medium', 'rocketmq-client', '4.9.3', 'REMEDIATING',
   CAST('{"rule_id":"OPENSCAN-RULE-2303","description":"message 加密使用 AES/ECB 无随机 IV，可差分分析","suggestion":"改用 AES/GCM","type":"sast","engine":"semgrep","fix_version":"改代码"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 3 DAY)),
  (14, 10, '硬编码密钥泄露（SAST）', 'high', 'rocketmq-client', '4.9.3', 'OPEN',
   CAST('{"rule_id":"OPENSCAN-RULE-2304","description":"HTTP 回调签名私钥硬编码在配置文件中","suggestion":"迁移至密钥管理服务（KMS），轮换泄露密钥","type":"sast","engine":"semgrep"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 3 DAY)),
  -- 日志审计 (task 15)
  (15, 11, 'Elasticsearch 内嵌 Log4Shell 触发', 'critical', 'elasticsearch', '7.17.3', 'OPEN',
   CAST('{"cve_id":"CVE-2021-44228","cvss_score":10.0,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","rule_id":"OPENSCAN-RULE-2401","description":"ES 内嵌 log4j 2.x，日志内容包含 ${jndi} 即触发","suggestion":"升级至 7.17.4+（内嵌 log4j 2.17.1）或加 JVM 参数关闭格式化查找","engine":"trivy","fix_version":"7.17.4"}' AS JSON),
   'EXPLOITABLE', '日志收集即触发，暴露面大', 'admin', DATE_SUB(NOW(), INTERVAL 4 DAY), DATE_SUB(NOW(), INTERVAL 5 DAY)),
  (15, 11, 'Flink 任意文件读取', 'high', 'flink', '1.15.0', 'OPEN',
   CAST('{"cve_id":"CVE-2020-17519","cvss_score":7.5,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","rule_id":"OPENSCAN-RULE-2402","description":"JobManager REST API 目录穿越读任意文件","suggestion":"升级 flink 至 1.11.3+ / 1.12.2+（如可达）","engine":"trivy","fix_version":"1.12.2"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 5 DAY)),
  (15, 11, 'SQL 注入模式（SAST）', 'high', 'kafka-streams', '3.1.0', 'CONFIRMED',
   CAST('{"rule_id":"OPENSCAN-RULE-2403","description":"日志检索接口拼接用户输入至 SQL 查询","suggestion":"改用参数化查询 / Elasticsearch 查询 DSL","type":"sast","engine":"semgrep"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 5 DAY)),
  -- 日志审计历史 (task 16)
  (16, 11, 'Log4Shell（历史已修复）', 'critical', 'elasticsearch', '7.6.0', 'FIXED',
   CAST('{"cve_id":"CVE-2021-44228","cvss_score":10.0,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","rule_id":"OPENSCAN-RULE-2501","description":"历史版本，升级到 7.17 已闭环","suggestion":"无","engine":"opensca"}' AS JSON),
   'FIXED', '随大版本升级闭环', 'admin', DATE_SUB(NOW(), INTERVAL 18 DAY), DATE_SUB(NOW(), INTERVAL 20 DAY)),
  (16, 11, 'ClickHouse 驱动重协商告警', 'low', 'clickhouse-jdbc', '0.3.2', 'FIXED',
   CAST('{"rule_id":"OPENSCAN-RULE-2502","description":"JDBC 连接允许 TLS 1.0 重协商","suggestion":"服务端禁用 TLS 1.0","type":"version-policy","engine":"opensca"}' AS JSON),
   'FIXED', '服务端已禁用 TLS1.0', 'admin', DATE_SUB(NOW(), INTERVAL 18 DAY), DATE_SUB(NOW(), INTERVAL 20 DAY)),
  -- API 网关 (task 17)
  (17, 12, 'jwt-go 算法混淆（alg=none）', 'critical', 'jwt-go', '3.2.2', 'OPEN',
   CAST('{"cve_id":"CVE-2020-26160","cvss_score":9.8,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","rule_id":"OPENSCAN-RULE-2601","description":"jwt-go 接受 alg=none，攻击者可伪造任意用户 token","suggestion":"升级 golang-jwt/jwt 至 v4，并强制校验签名算法为 RS256","engine":"trivy","fix_version":"v4.0.0"}' AS JSON),
   'EXPLOITABLE', '网关为入口，伪造 token 全站越权', 'admin', DATE_SUB(NOW(), INTERVAL 5 DAY), DATE_SUB(NOW(), INTERVAL 6 DAY)),
  (17, 12, 'x/crypto ssh 私钥数据外泄', 'high', 'x-crypto', '0.0.0', 'OPEN',
   CAST('{"cve_id":"CVE-2020-9283","cvss_score":7.4,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","rule_id":"OPENSCAN-RULE-2602","description":"golang.org/x/crypto/ssh 解析恶意私钥时泄露内存","suggestion":"升级 x/crypto 至 2020-02-20 之后版本","engine":"trivy"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 6 DAY)),
  (17, 12, 'GPL-2.0 许可证违规', 'medium', 'go-gin', '1.8.1', 'OPEN',
   CAST('{"rule_id":"OPENSCAN-RULE-2603","description":"网关闭源分发，依赖的 xx/组件 为 GPL-2.0，违反再分发义务","suggestion":"替换为 MIT/BSD 等价实现，或申请法务豁免","type":"license","engine":"opensca"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 6 DAY)),
  (17, 12, '自签名证书导致流量可被监听', 'low', 'certifi', '2021.10.8', 'OPEN',
   CAST('{"rule_id":"OPENSCAN-RULE-2604","description":"演示环境使用自签证书，生产审计阶段发现","suggestion":"上线前替换为受信 CA 证书","type":"sast","engine":"semgrep"}' AS JSON),
   'NOT_AFFECTED', '仅测试环境，不影响生产', 'admin', DATE_SUB(NOW(), INTERVAL 5 DAY), DATE_SUB(NOW(), INTERVAL 6 DAY)),
  (17, 12, 'certifi 版 CA 库过旧', 'medium', 'certifi', '2021.10.8', 'REMEDIATING',
   CAST('{"rule_id":"OPENSCAN-RULE-2605","description":"CA 库滞后导致新根证书不受信或中间人风险","suggestion":"升级 certifi 至 2023.5.7+","type":"version-policy","engine":"opensca","fix_version":"2023.5.7"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 6 DAY)),
  -- ERP 历史 (task 18)
  (18, 1, 'Log4Shell（ERP 历史修复记录）', 'critical', 'log4j-core', '2.14.1', 'FIXED',
   CAST('{"cve_id":"CVE-2021-44228","cvss_score":10.0,"cvss_vector":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","rule_id":"OPENSCAN-RULE-2701","description":"ERP 30 天前扫描的历史高危，已修复","suggestion":"无","engine":"opensca"}' AS JSON),
   'FIXED', '已升级 2.17.1', 'admin', DATE_SUB(NOW(), INTERVAL 28 DAY), DATE_SUB(NOW(), INTERVAL 30 DAY)),
  (18, 1, 'mysql-connector GPL 合规审查', 'medium', 'mysql-connector', '8.0.25', 'OPEN',
   CAST('{"rule_id":"OPENSCAN-RULE-2702","description":"GPL-2.0 依赖在闭源 ERP 中分发","suggestion":"评估 JDBC 驱动替代方案或购买商业许可","type":"license","engine":"opensca"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 30 DAY)),
  (18, 1, '反序列化输入防护不足（SAST）', 'medium', 'commons-collections', '3.2.2', 'OPEN',
   CAST('{"rule_id":"OPENSCAN-RULE-2703","description":"ObjectInputStream 未做类白名单过滤","suggestion":"使用 SerialKiller / Look-Ahead ObjectInputStream","type":"sast","engine":"semgrep"}' AS JSON),
   'NOT_STARTED', NULL, NULL, NULL, DATE_SUB(NOW(), INTERVAL 30 DAY));

-- ──────────────────────────────────────────────────────────
-- 22. 扩展审计日志（30 天分布，动作覆盖全生命周期）
-- ──────────────────────────────────────────────────────────
INSERT INTO audit_log (actor, action, target_type, target_id, detail_json, created_at)
SELECT * FROM (SELECT
  'admin' AS actor, 'LOGIN' AS action, 'user' AS target_type, 'admin' AS target_id,
  CAST('{"ip":"192.168.1.10"}' AS JSON) AS detail_json, DATE_SUB(NOW(), INTERVAL 30 DAY) AS created_at
UNION ALL SELECT '李四', 'LOGIN', 'user', 'lisi', CAST('{"ip":"192.168.1.52"}' AS JSON), DATE_SUB(NOW(), INTERVAL 29 DAY)
UNION ALL SELECT 'admin', 'PROJECT_CREATE', 'project', 'DEMO-ECOMM', CAST('{"name":"电商平台"}' AS JSON), DATE_SUB(NOW(), INTERVAL 28 DAY)
UNION ALL SELECT '吴十', 'SCAN_CREATE', 'scan_task', 'DEMO-BT-011', CAST('{"project":"电商平台","engines":["opensca","trivy","semgrep"]}' AS JSON), DATE_SUB(NOW(), INTERVAL 15 DAY)
UNION ALL SELECT 'admin', 'FINDING_CONFIRM', 'finding', 'DEMO-F-2102', CAST('{"title":"SpEL RCE","severity":"critical"}' AS JSON), DATE_SUB(NOW(), INTERVAL 14 DAY)
UNION ALL SELECT '张三', 'FINDING_REVIEW', 'finding', 'DEMO-F-2203', CAST('{"title":"fastjson 误报关闭","decision":"FALSE_POSITIVE"}' AS JSON), DATE_SUB(NOW(), INTERVAL 12 DAY)
UNION ALL SELECT 'admin', 'LICENSE_POLICY_UPDATE', 'license_policy', 'DEMO-LP-02', CAST('{"license":"GPL-2.0","action":"DENY"}' AS JSON), DATE_SUB(NOW(), INTERVAL 11 DAY)
UNION ALL SELECT '王五', 'LOGIN', 'user', 'wangwu', CAST('{"ip":"192.168.1.71"}' AS JSON), DATE_SUB(NOW(), INTERVAL 10 DAY)
UNION ALL SELECT 'admin', 'SYSTEM_SETTING_UPDATE', 'system_setting', 'token_hours', CAST('{"old":"12","new":"24"}' AS JSON), DATE_SUB(NOW(), INTERVAL 9 DAY)
UNION ALL SELECT 'admin', 'SBOM_UPLOAD', 'sbom', 'sboms/ecomm-20260920.cdx.json', CAST('{"format":"cyclonedx"}' AS JSON), DATE_SUB(NOW(), INTERVAL 8 DAY)
UNION ALL SELECT 'admin', 'REPORT_GENERATE', 'report', 'DEMO-R-011', CAST('{"format":"pdf"}' AS JSON), DATE_SUB(NOW(), INTERVAL 7 DAY)
UNION ALL SELECT '吴十', 'SCAN_RETRY', 'scan_task', 'DEMO-BT-013', CAST('{"reason":"磁盘扩容后重试"}' AS JSON), DATE_SUB(NOW(), INTERVAL 4 DAY)
UNION ALL SELECT 'admin', 'REMEDIATION_DRAFT_GENERATE', 'remediation_draft', 'DEMO-D-01', CAST('{"finding":"jwt-go 算法混淆"}' AS JSON), DATE_SUB(NOW(), INTERVAL 6 DAY)
UNION ALL SELECT 'admin', 'COPILOT_CHAT', 'copilot_conversation', 'DEMO-C-03', CAST('{"question":"电商平台 SpEL 修复优先级"}' AS JSON), DATE_SUB(NOW(), INTERVAL 5 DAY)
UNION ALL SELECT 'admin', 'ASSET_SYNC', 'asset', 'DEMO-A-09', CAST('{"count":30}' AS JSON), DATE_SUB(NOW(), INTERVAL 5 DAY)) t
ON DUPLICATE KEY UPDATE detail_json = VALUES(detail_json);

-- ──────────────────────────────────────────────────────────
-- 23. 扩展报告 / SBOM（8-12 号项目）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO report (scan_task_id, business_task_id, name, format, object_key) VALUES
  (9,  'DEMO-BT-009', '移动端 App - 扫描报告',       'html', 'reports/app-20260919.html'),
  (9,  'DEMO-BT-009', '移动端 App - 扫描报告',       'pdf',  'reports/app-20260919.pdf'),
  (11, 'DEMO-BT-011', '电商平台 - 安全评估报告',     'html', 'reports/ecomm-20260920.html'),
  (11, 'DEMO-BT-011', '电商平台 - 安全评估报告',     'pdf',  'reports/ecomm-20260920.pdf'),
  (11, 'DEMO-BT-011', '电商平台 - 安全评估报告',     'json', 'reports/ecomm-20260920.json'),
  (12, 'DEMO-BT-012', '电商平台 - 历史扫描报告',     'html', 'reports/ecomm-20260909.html'),
  (14, 'DEMO-BT-014', '消息中间件平台 - 扫描报告',   'html', 'reports/mq-20260918.html'),
  (15, 'DEMO-BT-015', '日志审计系统 - 扫描报告',     'html', 'reports/log-20260916.html'),
  (16, 'DEMO-BT-016', '日志审计系统 - 历史报告',     'html', 'reports/log-20260901.html'),
  (17, 'DEMO-BT-017', 'API 网关 - 扫描报告',         'html', 'reports/apigw-20260915.html'),
  (18, 'DEMO-BT-018', 'ERP 核心系统 - 月度复扫',     'html', 'reports/erp-20260822.html');

INSERT IGNORE INTO sbom_record (scan_task_id, project_id, format, object_key) VALUES
  (9,  8,  'cyclonedx', 'sboms/app-20260919.cdx.json'),
  (11, 9,  'cyclonedx', 'sboms/ecomm-20260920.cdx.json'),
  (12, 9,  'cyclonedx', 'sboms/ecomm-20260909.cdx.json'),
  (14, 10, 'cyclonedx', 'sboms/mq-20260918.cdx.json'),
  (15, 11, 'cyclonedx', 'sboms/log-20260916.cdx.json'),
  (17, 12, 'cyclonedx', 'sboms/apigw-20260915.cdx.json');

-- ──────────────────────────────────────────────────────────
-- 24. 扩展许可证策略（default 租户）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO license_policy
  (tenant_id, license_id, action, obligation, note, updated_by)
VALUES
  (1, 'EPL-2.0',    'ALLOW',  '修改后文件仍需 EPL 声明',                    '', 'admin'),
  (1, 'EPL-1.0',    'ALLOW',  '修改后文件仍需 EPL 声明',                    '', 'admin'),
  (1, 'CDDL-1.0',   'REVIEW', '必需保留版权声明与 CDDL 许可文本',           '需法务复审', 'admin'),
  (1, 'CDDL-1.1',   'REVIEW', '必需保留版权声明与 CDDL 许可文本',           '需法务复审', 'admin'),
  (1, 'Artistic-2.0','ALLOW', '允许商业使用，需保留许可声明',               '', 'admin'),
  (1, 'Unlicense',  'ALLOW',  '公有领域，无限制',                           '', 'admin'),
  (1, 'Vim',        'ALLOW',  '可自由分发，需保留声明',                     '', 'admin'),
  (1, 'OFL-1.1',    'ALLOW',  '字体许可证，允许嵌入',                       '', 'admin'),
  (1, '0BSD',       'ALLOW',  '近乎公有领域',                               '', 'admin'),
  (1, 'AFL-3.0',    'ALLOW',  '宽松许可',                                   '', 'admin'),
  (1, 'CC-BY-4.0',  'REVIEW', '署名即可，需附许可链接',                     '设计素材库专用', 'admin');

-- ──────────────────────────────────────────────────────────
-- 25. 扩展组件拓扑（电商平台 microservice 依赖图，挂 task 12，default 租户）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO component_node
  (tenant_id, project_id, scan_task_id, node_ref, node_hash, name, version, ecosystem, source) VALUES
  (1, 9, 12, 'bom-ecomm-app',     MD5('bom-ecomm-app'),     'ecomm-app',         '1.0.0',  'maven', 'sca'),
  (1, 9, 12, 'bom-next',          MD5('bom-next'),          'next',              '12.1.0', 'npm',   'sca'),
  (1, 9, 12, 'bom-react',         MD5('bom-react'),         'react',             '17.0.2', 'npm',   'sca'),
  (1, 9, 12, 'bom-gateway',       MD5('bom-gateway'),       'ecomm-gateway',     '1.0.0',  'maven', 'sca'),
  (1, 9, 12, 'bom-order-svc',     MD5('bom-order-svc'),     'ecomm-order-svc',   '1.0.0',  'maven', 'sca'),
  (1, 9, 12, 'bom-user-svc',      MD5('bom-user-svc'),      'ecomm-user-svc',    '1.0.0',  'maven', 'sca'),
  (1, 9, 12, 'bom-spring-web',    MD5('bom-spring-web'),    'spring-boot-starter-web', '2.6.6', 'maven', 'sca'),
  (1, 9, 12, 'bom-netty',         MD5('bom-netty'),         'netty-handler',     '4.1.86', 'maven', 'sca'),
  (1, 9, 12, 'bom-kafka',         MD5('bom-kafka'),         'kafka-clients',     '3.1.0',  'maven', 'sca'),
  (1, 9, 12, 'bom-redis',         MD5('bom-redis'),         'lettuce-core',      '6.1.6',  'maven', 'sca'),
  (1, 9, 12, 'bom-mysql',         MD5('bom-mysql'),         'mysql-connector-j', '8.0.29', 'maven', 'sca'),
  (1, 9, 12, 'bom-nacos',         MD5('bom-nacos'),         'nacos-client',      '2.1.0',  'maven', 'sca'),
  (1, 9, 12, 'bom-spring-core',   MD5('bom-spring-core'),   'spring-core',       '5.3.18', 'maven', 'sca'),
  (1, 9, 12, 'bom-log4j',         MD5('bom-log4j'),         'log4j-core',        '2.14.1', 'maven', 'sca');

INSERT IGNORE INTO component_edge
  (tenant_id, project_id, scan_task_id, from_ref, to_ref, from_hash, to_hash) VALUES
  (1, 9, 12, 'bom-ecomm-app', 'bom-next',      MD5('bom-ecomm-app'), MD5('bom-next')),
  (1, 9, 12, 'bom-ecomm-app', 'bom-react',     MD5('bom-ecomm-app'), MD5('bom-react')),
  (1, 9, 12, 'bom-ecomm-app', 'bom-gateway',   MD5('bom-ecomm-app'), MD5('bom-gateway')),
  (1, 9, 12, 'bom-gateway',   'bom-spring-web',MD5('bom-gateway'),   MD5('bom-spring-web')),
  (1, 9, 12, 'bom-gateway',   'bom-netty',     MD5('bom-gateway'),   MD5('bom-netty')),
  (1, 9, 12, 'bom-order-svc', 'bom-spring-web',MD5('bom-order-svc'), MD5('bom-spring-web')),
  (1, 9, 12, 'bom-order-svc', 'bom-kafka',     MD5('bom-order-svc'), MD5('bom-kafka')),
  (1, 9, 12, 'bom-order-svc', 'bom-redis',     MD5('bom-order-svc'), MD5('bom-redis')),
  (1, 9, 12, 'bom-order-svc', 'bom-mysql',     MD5('bom-order-svc'), MD5('bom-mysql')),
  (1, 9, 12, 'bom-user-svc',  'bom-spring-web',MD5('bom-user-svc'),  MD5('bom-spring-web')),
  (1, 9, 12, 'bom-user-svc',  'bom-redis',     MD5('bom-user-svc'),  MD5('bom-redis')),
  (1, 9, 12, 'bom-user-svc',  'bom-nacos',     MD5('bom-user-svc'),  MD5('bom-nacos')),
  (1, 9, 12, 'bom-spring-web','bom-spring-core', MD5('bom-spring-web'), MD5('bom-spring-core')),
  (1, 9, 12, 'bom-spring-core','bom-log4j',     MD5('bom-spring-core'), MD5('bom-log4j')),
  (1, 9, 12, 'bom-netty',     'bom-log4j',     MD5('bom-netty'),     MD5('bom-log4j')),
  (1, 9, 12, 'bom-kafka',     'bom-spring-core', MD5('bom-kafka'),   MD5('bom-spring-core'));

-- ──────────────────────────────────────────────────────────
-- 26. 扩展系统设置（白名单键 token_hours / audit_log_enabled）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO system_setting (setting_key, setting_value) VALUES
  ('token_hours', '24'),
  ('audit_log_enabled', 'true');

-- ──────────────────────────────────────────────────────────
-- 27. 扩展 AI Copilot 会话（管理员本人，default 租户）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO copilot_conversation
  (id, tenant_id, user_id, username, title, page, resource_type, resource_id,
   message_count, expires_at, created_at)
VALUES
  (3, 1, 1, 'admin', '电商平台 SpEL RCE 影响评估', '/risk-center', 'finding', 'DEMO-F-2102', 4,
   DATE_ADD(NOW(), INTERVAL 30 DAY), DATE_SUB(NOW(), INTERVAL 5 DAY)),
  (4, 1, 1, 'admin', 'API 网关许可证合规咨询',   '/license-policy', 'project', 'DEMO-APIGW', 2,
   DATE_ADD(NOW(), INTERVAL 30 DAY), DATE_SUB(NOW(), INTERVAL 3 DAY));

INSERT IGNORE INTO copilot_message (conversation_id, role, content) VALUES
  (3, 'user',      'SpEL RCE（CVE-2022-22950）在电商平台的可达性如何？影响哪些业务？'),
  (3, 'assistant', '**可达性分析**：\n\n- 漏洞组件：spring-exp 通过 spring-boot-starter-web 引入\n- 危险调用点：优惠券模板使用 `SpelExpressionParser.parseExpression` 直接求值\n- **判定：EXPLOITABLE**，受影响业务：优惠券、秒杀、营销活动\n\n修复优先级 P0，建议 24-48 小时内完成。'),
  (3, 'user',      '给出修复方案和回滚预案'),
  (3, 'assistant', '**修复方案**：\n\n1. 升级 spring-expression 至 5.3.17+（首选）\n2. 若短期无法升级：对模板输入做白名单校验，禁止 `${...}` 表达式\n3. 回滚预案：保留旧版本镜像，灰度开关控制新版本流量\n4. 修复后重扫验证（建议接入 CI 门禁）'),
  (4, 'user',      '网关项目里有 GPL-2.0 组件，能否直接使用？'),
  (4, 'assistant', '**合规风险提示**：\n\n- 当前策略：GPL-2.0 = DENY（见许可证策略）\n- 网关闭源分发场景下，GPL-2.0 会污染闭源代码，**禁止引入**\n- 建议：替换为 MIT/BSD 等价实现，或向法务申请豁免评估\n- 已生成修复草稿，可在「修复建议」中查看');

-- ──────────────────────────────────────────────────────────
-- 28. 扩展 AI 修复草稿（管理员，default 租户）
-- ──────────────────────────────────────────────────────────
INSERT IGNORE INTO remediation_draft
  (tenant_id, user_id, username, finding_id, project_id, component, severity, title,
   content, status, source, model, prompt_version, finding_updated_at,
   reviewed_by, reviewed_at, review_comment)
SELECT 1, 1, 'admin', f.id, st.project_id, f.component_name, f.severity, f.title,
  CONCAT('## 修复建议：', f.title, '\n\n',
         '**CVE**: ', f.raw_json->>'$.cve_id', '\n',
         '**CVSS**: ', f.raw_json->>'$.cvss_score', '\n\n',
         '### 推荐方案\n', f.raw_json->>'$.suggestion', '\n\n',
         '### 实施步骤\n',
         '1. 升级依赖版本\n',
         '2. 更新签名校验逻辑，禁用 alg=none\n',
         '3. 回归测试：登录/鉴权相关用例\n',
         '4. 灰度发布并复扫'),
  'DRAFT', 'LLM', 'deepseek-chat', 'v3',
  f.created_at,
  NULL, NULL, NULL
FROM finding f
JOIN scan_task st ON f.scan_task_id = st.id
WHERE st.business_task_id = 'DEMO-BT-017'
  AND f.title = 'jwt-go 算法混淆（alg=none）'
LIMIT 1;

INSERT IGNORE INTO remediation_draft
  (tenant_id, user_id, username, finding_id, project_id, component, severity, title,
   content, status, source, model, prompt_version, finding_updated_at,
   reviewed_by, reviewed_at, review_comment)
SELECT 1, 1, 'admin', f.id, st.project_id, f.component_name, f.severity, f.title,
  CONCAT('## 修复建议：', f.title, '\n\n',
         '**CVE**: ', f.raw_json->>'$.cve_id', '\n\n',
         '### 已审核方案\n',
         '升级 spring-expression 至 5.3.17+，配合模板白名单校验。'),
  'APPROVED', 'LLM', 'deepseek-chat', 'v3',
  f.created_at,
  'admin', DATE_SUB(NOW(), INTERVAL 3 DAY), '方案合理，按计划执行'
FROM finding f
JOIN scan_task st ON f.scan_task_id = st.id
WHERE st.business_task_id = 'DEMO-BT-011'
  AND f.title = 'Spring 表达式注入 SpEL RCE'
LIMIT 1;

SET FOREIGN_KEY_CHECKS = 1;
