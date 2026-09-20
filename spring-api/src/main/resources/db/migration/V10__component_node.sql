-- 依赖拓扑的节点表：与 component_edge 一起，把"图"落到库里。
--
-- 为什么要单独一张节点表（而不是查询时从 asset 表临时拼）：
--   `asset` 是"资产清单"口径（按项目+名称+版本去重，供资产中心/许可证分析用），
--   而图的节点必须与边的 `from_ref/to_ref` **坐标完全一致**，否则边连不到点上。
--   两者来源不同（边来自 SBOM 的 bom-ref/purl，资产来自扫描组件），一旦分头归一化
--   就会出现"有边、但边指向的节点不存在"的静默错图。落库时归一化一次，之后只读库。
--
-- 为什么节点 id 用 VARCHAR(512) 而不是哈希：节点要按 id 与业务表关联查询（可读、可排障），
--   唯一键走 (scan_task_id, node_hash)，理由同 component_edge（避开 3072 字节索引上限）。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V10__component_node.rollback.sql（手工执行）

CREATE TABLE IF NOT EXISTS component_node (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  tenant_id BIGINT NOT NULL,
  project_id BIGINT NULL,
  scan_task_id BIGINT NULL,
  node_ref VARCHAR(512) NOT NULL,
  node_hash CHAR(32) NOT NULL,
  name VARCHAR(300) NOT NULL DEFAULT '',
  version VARCHAR(120) NOT NULL DEFAULT '',
  ecosystem VARCHAR(80) NOT NULL DEFAULT '',
  source VARCHAR(32) NOT NULL DEFAULT 'sca',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uk_component_node (scan_task_id, node_hash),
  INDEX idx_component_node_project (project_id),
  INDEX idx_component_node_ref (node_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
