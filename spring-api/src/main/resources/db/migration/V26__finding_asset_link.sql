-- 风险 ↔ 资产 显式关联（V26）。
--
-- 为什么需要这一列：finding 只有 project_id + component_name/component_version，与 asset 的
--   (project_id, name, version) 只能靠字符串隐式对齐。名字写法一变，"这个资产有哪些风险"就查不到，
--   资产级风险聚合 / 重要性加权 / 资产级闭环跟踪都无从谈起——「围绕资产做供应链评估」只在项目层级成立。
--
-- 为什么 asset_id 可空，且 NULL 有语义：NULL = 该发现不是组件级风险（SHEEP.yaml / Cargo.toml 这类
--   文件、配置、IaC、密钥发现），或无法唯一归属到某个资产。实测 1675 条里 764 条属前者，
--   它们本来就不对应任何组件资产。宁可留空，也不猜一个资产——猜错会让资产风险画像出现假数据，
--   比空着更糟，而且会被当成"这个资产确实有这条风险"带进报告。
--
-- 回填规则（与 FindingService#resolveAssetId 入库时共用同一套，两处改动必须同步）：
--   1. 精确（finding 带 version）：(project_id, name, version) 全等，且**恰好命中 1 条**才写。
--      (project_id,name,version) 在库里没有唯一约束（实测重复组 0 只说明当前数据干净），所以
--      这里显式数一遍：多条命中说明数据脏了，按 id 大小挑一条就是"猜"，一律留 NULL。
--      带 version 是硬前提：没有 version 就没有"精确"可言，交给规则 2，否则 ''='' 会让
--      "同名多版本"的资产被错误地当成精确命中（8 个资产的 version 为空）。
--   2. 收窄（仅当 finding 缺 version）：同项目内同名资产**恰好 1 条**才写。同名多条 = 说不清是哪一条，
--      保持 NULL（当前实测歧义 0 例；将来出现也必须留空，不能按 id 最小/最大去挑）。
--   3. 其余 → NULL。
--
-- 为什么回填是两条带 `WHERE asset_id IS NULL` 的 UPDATE：脚本可重跑（幂等），只补尚未关联的行，
--   不会覆盖人工或后续入库写下的值。规则 1 必须先跑：精确命中优先于"同名唯一"的收窄。
--
-- 为什么 ON DELETE SET NULL：删资产时关联风险不悬空（退化为"非组件级"），也不会因外键挡住删资产。
--   不用 CASCADE：删资产会连带删掉风险记录，而风险是审计与复测的证据，不能跟着资产消失。
--
-- 索引 idx_asset：资产详情页要按 assetId 反查（GET /findings?assetId=），没有它每次都是全表扫。
--   外键也会用这个索引，所以先建索引再加约束（否则 MySQL 会另建一个同义索引）。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V26__finding_asset_link.rollback.sql（手工执行）

ALTER TABLE finding ADD COLUMN asset_id BIGINT NULL AFTER project_id;
ALTER TABLE finding ADD KEY idx_asset (asset_id);
ALTER TABLE finding ADD CONSTRAINT fk_finding_asset FOREIGN KEY (asset_id)
  REFERENCES asset(id) ON DELETE SET NULL;

-- 规则 1：精确匹配 (project_id, name, version)，且唯一命中
UPDATE finding f
JOIN asset a
  ON a.project_id = f.project_id
 AND a.name = f.component_name
 AND a.version = f.component_version
SET f.asset_id = a.id
WHERE f.asset_id IS NULL
  AND f.project_id IS NOT NULL
  AND f.component_version <> ''
  AND (SELECT COUNT(*) FROM asset a2
        WHERE a2.project_id = f.project_id
          AND a2.name = f.component_name
          AND a2.version = f.component_version) = 1;

-- 规则 2：缺 version 且同项目内同名资产恰好 1 条（同名多条一律留 NULL）
UPDATE finding f
JOIN asset a
  ON a.project_id = f.project_id
 AND a.name = f.component_name
SET f.asset_id = a.id
WHERE f.asset_id IS NULL
  AND f.project_id IS NOT NULL
  AND (f.component_version IS NULL OR f.component_version = '')
  AND (SELECT COUNT(*) FROM asset a2
        WHERE a2.project_id = f.project_id AND a2.name = f.component_name) = 1;
