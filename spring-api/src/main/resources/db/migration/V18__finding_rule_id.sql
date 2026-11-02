-- A-02：finding.rule_id 列化（整改清单 P0 第一项）
--
-- 为什么需要：rule_id 长期只存在于 raw_json JSON 列里，任何按规则维度的查询
-- （合规统计、按规则筛选、规则命中率）都要逐行 JSON_EXTRACT，无法走索引；
-- 且引擎产出三种命名规范并存（MALICIOUS_001 / LIFECYCLE-ALPHA / generic.secrets.*），
-- 上游消费方只能靠前缀猜测——2026-11-01 合规映射 0% 事故的直接根因。
--
-- 设计决策（2026-11-01 整改评审修订）：
--   列存**原始 rule_id**（扫描器产出的唯一身份），不做大小写/分隔符归一——
--   归一会让 DB 列与 raw_json 出现两个身份，破坏既有数据的可追溯性。
--   命名收敛改为两条软约束：① 新规则遵循 <域>_<规则名>_<序号>；② 映射层
--   （compliance_frameworks）保持大小写不敏感多前缀匹配，兼容存量变体。
--
-- 回滚脚本：src/main/resources/db/rollback/V18__finding_rule_id.rollback.sql（手工执行）

ALTER TABLE finding
  ADD COLUMN rule_id VARCHAR(191) NULL AFTER component_version;

CREATE INDEX idx_finding_rule_id ON finding (rule_id);

-- A-11：引擎来源生成列——前端「按引擎归因」筛选原先靠拉批后前端过滤
-- （CLIENT_FILTER_FETCH_SIZE=500），服务端无法下推；生成列 + 索引补齐。
-- source 取 extra_data.source（引擎写入的统一归属字段，与扫描服务侧同口径）。
ALTER TABLE finding
  ADD COLUMN source VARCHAR(64) GENERATED ALWAYS AS (
    JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.extra_data.source'))
  ) STORED;

CREATE INDEX idx_finding_source ON finding (source);

-- 存量回填：从 raw_json 提取（截断到 191 与列宽一致）
UPDATE finding
   SET rule_id = LEFT(JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.rule_id')), 191)
 WHERE rule_id IS NULL
   AND raw_json IS NOT NULL
   AND JSON_EXTRACT(raw_json, '$.rule_id') IS NOT NULL;
-- source 为 STORED 生成列，建列时自动回填，无需手工 UPDATE
