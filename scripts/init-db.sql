-- OpenSCA Scanner — 数据库初始化脚本
-- 自动在 PostgreSQL 首次启动时执行

-- ──────────────────────────────────
-- 用户表
-- ──────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(64) UNIQUE NOT NULL,
    password VARCHAR(128) NOT NULL,
    role VARCHAR(16) NOT NULL DEFAULT 'user',
    display_name VARCHAR(128) NOT NULL DEFAULT '',
    email VARCHAR(256) DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 不再自动插入默认用户。
-- 生产和演示环境应通过 OPENSCA_USERS 注入用户配置，密码建议使用 PBKDF2 哈希。

-- ──────────────────────────────────
-- 扫描任务表
-- ──────────────────────────────────
CREATE TABLE IF NOT EXISTS scan_tasks (
    scan_id VARCHAR(32) PRIMARY KEY,
    tenant_id VARCHAR(64) DEFAULT '',
    workspace_id VARCHAR(64) DEFAULT '',
    project_id VARCHAR(64) DEFAULT '',
    project_name VARCHAR(256) NOT NULL DEFAULT '',
    customer_name VARCHAR(256) DEFAULT '',
    owner VARCHAR(128) DEFAULT '',
    tags TEXT DEFAULT '[]',
    project_path TEXT NOT NULL DEFAULT '',
    status VARCHAR(16) NOT NULL DEFAULT 'pending',
    overall_score REAL DEFAULT 0.0,
    overall_level VARCHAR(16) DEFAULT '',
    total_components INTEGER DEFAULT 0,
    total_findings INTEGER DEFAULT 0,
    report_paths TEXT DEFAULT '[]',       -- JSON array
    request_data JSONB DEFAULT '{}',
    error TEXT DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP,
    started_at TIMESTAMP,
    queued_at TIMESTAMP,
    retry_count INTEGER DEFAULT 0,
    parent_scan_id VARCHAR(32) DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_scan_tasks_status ON scan_tasks(status);
CREATE INDEX IF NOT EXISTS idx_scan_tasks_created ON scan_tasks(created_at DESC);

-- ──────────────────────────────────
-- 租户/工作区隔离
-- ──────────────────────────────────
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(256) NOT NULL,
    description TEXT DEFAULT '',
    status VARCHAR(32) DEFAULT 'active',
    metadata JSONB DEFAULT '{}',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS workspaces (
    workspace_id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) DEFAULT '',
    name VARCHAR(256) NOT NULL,
    description TEXT DEFAULT '',
    status VARCHAR(32) DEFAULT 'active',
    metadata JSONB DEFAULT '{}',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_workspaces_tenant ON workspaces(tenant_id);

-- ──────────────────────────────────
-- 评估项目档案表
-- ──────────────────────────────────
CREATE TABLE IF NOT EXISTS projects (
    project_id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) DEFAULT '',
    workspace_id VARCHAR(64) DEFAULT '',
    project_name VARCHAR(256) NOT NULL,
    customer_name VARCHAR(256) DEFAULT '',
    owner VARCHAR(128) DEFAULT '',
    tags JSONB DEFAULT '[]',
    description TEXT DEFAULT '',
    status VARCHAR(32) DEFAULT 'active',
    metadata JSONB DEFAULT '{}',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_projects_name ON projects(project_name);
CREATE INDEX IF NOT EXISTS idx_projects_scope ON projects(tenant_id, workspace_id);

CREATE TABLE IF NOT EXISTS project_members (
    id SERIAL PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    username VARCHAR(64) NOT NULL,
    role VARCHAR(32) DEFAULT 'viewer',
    permissions JSONB DEFAULT '[]',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(project_id, username)
);

CREATE INDEX IF NOT EXISTS idx_project_members_project ON project_members(project_id);

-- ──────────────────────────────────
-- 供应商档案表
-- ──────────────────────────────────
CREATE TABLE IF NOT EXISTS suppliers (
    supplier_id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) DEFAULT '',
    workspace_id VARCHAR(64) DEFAULT '',
    name VARCHAR(256) NOT NULL,
    contact VARCHAR(128) DEFAULT '',
    email VARCHAR(256) DEFAULT '',
    phone VARCHAR(64) DEFAULT '',
    qualification_status VARCHAR(64) DEFAULT '未评估',
    risk_level VARCHAR(32) DEFAULT 'unknown',
    blacklist BOOLEAN DEFAULT FALSE,
    components JSONB DEFAULT '[]',
    metadata JSONB DEFAULT '{}',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_suppliers_name ON suppliers(name);

-- ──────────────────────────────────
-- 扫描结果表（原始结果 JSON）
-- ──────────────────────────────────
CREATE TABLE IF NOT EXISTS scan_results (
    scan_id VARCHAR(32) PRIMARY KEY REFERENCES scan_tasks(scan_id) ON DELETE CASCADE,
    result_data JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ──────────────────────────────────
-- 资产清单表
-- ──────────────────────────────────
CREATE TABLE IF NOT EXISTS assets (
    id SERIAL PRIMARY KEY,
    tenant_id VARCHAR(64) DEFAULT '',
    workspace_id VARCHAR(64) DEFAULT '',
    project_id VARCHAR(64) DEFAULT '',
    project_name VARCHAR(256) NOT NULL DEFAULT '',
    supplier_id VARCHAR(64) DEFAULT '',
    component_name VARCHAR(256) NOT NULL,
    component_version VARCHAR(128) NOT NULL DEFAULT '',
    ecosystem VARCHAR(64) DEFAULT '',
    purl VARCHAR(512) DEFAULT '',
    license_name VARCHAR(128) DEFAULT '',
    license_spdx_id VARCHAR(64) DEFAULT '',
    risk_score REAL DEFAULT 0.0,
    risk_level VARCHAR(16) DEFAULT 'unknown',
    findings_count INTEGER DEFAULT 0,
    critical_count INTEGER DEFAULT 0,
    last_scan_id VARCHAR(32) REFERENCES scan_tasks(scan_id) ON DELETE SET NULL,
    metadata JSONB DEFAULT '{}',
    first_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_assets_component ON assets(component_name);
CREATE INDEX IF NOT EXISTS idx_assets_project ON assets(project_name);
CREATE UNIQUE INDEX IF NOT EXISTS idx_assets_scope_unique
    ON assets(tenant_id, workspace_id, project_name, component_name, component_version, ecosystem);

-- ──────────────────────────────────
-- 风险发现表（生命周期状态）
-- ──────────────────────────────────
CREATE TABLE IF NOT EXISTS findings (
    finding_id VARCHAR(128) PRIMARY KEY,
    scan_id VARCHAR(32) REFERENCES scan_tasks(scan_id) ON DELETE CASCADE,
    tenant_id VARCHAR(64) DEFAULT '',
    workspace_id VARCHAR(64) DEFAULT '',
    project_id VARCHAR(64) DEFAULT '',
    project_name VARCHAR(256) DEFAULT '',
    component_name VARCHAR(256) DEFAULT '',
    component_version VARCHAR(128) DEFAULT '',
    title TEXT DEFAULT '',
    severity VARCHAR(32) DEFAULT '',
    category VARCHAR(64) DEFAULT '',
    status VARCHAR(32) DEFAULT '待确认',
    data JSONB DEFAULT '{}',
    status_history JSONB DEFAULT '[]',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_name);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);

CREATE TABLE IF NOT EXISTS finding_retests (
    id SERIAL PRIMARY KEY,
    finding_id VARCHAR(128) NOT NULL,
    tester VARCHAR(128) DEFAULT '',
    result VARCHAR(32) DEFAULT 'passed',
    status VARCHAR(32) DEFAULT '已复测',
    comment TEXT DEFAULT '',
    evidence JSONB DEFAULT '{}',
    tested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_finding_retests_finding ON finding_retests(finding_id);

-- ──────────────────────────────────
-- SBOM 记录表
-- ──────────────────────────────────
CREATE TABLE IF NOT EXISTS sbom_records (
    id SERIAL PRIMARY KEY,
    record_key VARCHAR(128) DEFAULT '',
    tenant_id VARCHAR(64) DEFAULT '',
    workspace_id VARCHAR(64) DEFAULT '',
    project_id VARCHAR(64) DEFAULT '',
    project_name VARCHAR(256) NOT NULL,
    scan_id VARCHAR(32),
    sbom_data JSONB NOT NULL DEFAULT '{}',
    format VARCHAR(32) NOT NULL DEFAULT 'cyclonedx',
    version VARCHAR(32) NOT NULL DEFAULT '1.5',
    source VARCHAR(64) DEFAULT 'upload',
    metadata JSONB DEFAULT '{}',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_sbom_project ON sbom_records(project_name);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sbom_record_key
    ON sbom_records(record_key) WHERE record_key <> '';

-- ──────────────────────────────────
-- 审计日志表
-- ──────────────────────────────────
CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    scan_id VARCHAR(32),
    tenant_id VARCHAR(64) DEFAULT '',
    workspace_id VARCHAR(64) DEFAULT '',
    project_id VARCHAR(64) DEFAULT '',
    action VARCHAR(64) NOT NULL DEFAULT 'scan',
    project_name VARCHAR(256) DEFAULT '',
    total_components INTEGER DEFAULT 0,
    total_findings INTEGER DEFAULT 0,
    overall_score REAL DEFAULT 0.0,
    overall_level VARCHAR(16) DEFAULT '',
    engines_used TEXT DEFAULT '[]',      -- JSON array
    metadata JSONB DEFAULT '{}',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);

-- ──────────────────────────────────
-- 系统/策略配置表
-- ──────────────────────────────────
CREATE TABLE IF NOT EXISTS configs (
    config_key VARCHAR(128) PRIMARY KEY,
    config_value JSONB NOT NULL DEFAULT '{}',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 兼容已有库升级
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) DEFAULT '';
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS workspace_id VARCHAR(64) DEFAULT '';
ALTER TABLE projects ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) DEFAULT '';
ALTER TABLE projects ADD COLUMN IF NOT EXISTS workspace_id VARCHAR(64) DEFAULT '';
ALTER TABLE suppliers ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) DEFAULT '';
ALTER TABLE suppliers ADD COLUMN IF NOT EXISTS workspace_id VARCHAR(64) DEFAULT '';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) DEFAULT '';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS workspace_id VARCHAR(64) DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS workspace_id VARCHAR(64) DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS project_id VARCHAR(64) DEFAULT '';
ALTER TABLE sbom_records ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) DEFAULT '';
ALTER TABLE sbom_records ADD COLUMN IF NOT EXISTS workspace_id VARCHAR(64) DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS workspace_id VARCHAR(64) DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS project_id VARCHAR(64) DEFAULT '';
