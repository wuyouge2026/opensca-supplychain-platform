-- 二进制制品分析历史持久化（P2）
-- 此前 /api/binary/upload 只返回即时结果，前端 state 刷新即丢；落一行记录供列表/详情复用。
CREATE TABLE IF NOT EXISTS binary_asset (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  tenant_id BIGINT NOT NULL,
  project_id BIGINT NULL,
  binary_id VARCHAR(120) NOT NULL,
  filename VARCHAR(255) NOT NULL,
  file_type VARCHAR(64) NOT NULL DEFAULT '',
  size_bytes BIGINT NOT NULL DEFAULT 0,
  result_json JSON NULL,
  created_by VARCHAR(120) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uk_binary_asset_binary_id (binary_id),
  INDEX idx_binary_asset_tenant_project (tenant_id, project_id, created_at),
  CONSTRAINT fk_binary_asset_project FOREIGN KEY (project_id) REFERENCES project(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
