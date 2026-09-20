-- 组件依赖边：把扫描产物里的依赖关系落到库里，供供应链拓扑（P1 ⑦）直接读。
--
-- 为什么落库，而不是每次去读 MinIO 里的 SBOM：
--   1. 图接口要按项目/扫描任务任意聚合，读库比"跨服务拉对象再解析"稳定得多；
--   2. 依赖关系带时间维度（同一项目不同扫描的依赖会变），落库才能做"依赖变化对比"；
--   3. SBOM 里同一个组件可能有 bom-ref / purl / name@version 多种写法，
--      落库时归一化一次，避免每次查询都重新解析。
--
-- 为什么唯一键用 md5 哈希而不是原文：
--   purl 可达数百字符，`UNIQUE KEY (scan_task_id, from_ref, to_ref)` 在 utf8mb4 下
--   超过 InnoDB 的 3072 字节索引上限（实测 ERROR 1071 Specified key was too long）。
--   原文列保留用于展示与排查，唯一性判定与查询走 32 字符的哈希列。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V9__component_edge.rollback.sql（手工执行）

CREATE TABLE IF NOT EXISTS component_edge (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  tenant_id BIGINT NOT NULL,
  project_id BIGINT NULL,
  scan_task_id BIGINT NULL,
  from_ref VARCHAR(512) NOT NULL,
  to_ref VARCHAR(512) NOT NULL,
  from_hash CHAR(32) NOT NULL,
  to_hash CHAR(32) NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uk_component_edge (scan_task_id, from_hash, to_hash),
  INDEX idx_component_edge_project (project_id),
  INDEX idx_component_edge_from (from_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
