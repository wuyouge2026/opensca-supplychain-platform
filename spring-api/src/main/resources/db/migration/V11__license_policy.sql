-- 许可证策略表（P1 ⑤「策略即代码」）。
--
-- 为什么独立成表而不是复用 V7 的 system_setting（KV）：
--   策略是**结构化集合**（一条许可证一条规则），要按 license_id 精确命中、要能列举与逐条启停；
--   塞进一个 JSON 字符串后，任何一次改动都要读改写整块，且没法用唯一键挡住重复规则。
--
-- 为什么 (tenant_id, license_id) 唯一：同一租户同一许可证只允许一条规则，
--   否则"两条冲突规则哪条生效"会变成运行期偶然（取决于查询顺序），判定结果不可复现。
--   license_id = '*' 表示兜底规则（无精确命中时用它）；兜底同样只允许一条。
--
-- 为什么 action 不用 CHECK 约束：动作集合会演进（现在 ALLOW/DENY/REVIEW），
--   校验放 Java 侧（与 finding.vex_status 同一做法）便于给出可读错误；DB 只保证非空与长度。
--
-- 判定红线（服务层实现，此处记录以免后人误读表）：
--   没有命中任何规则 → REVIEW（绝不默认 ALLOW）；组件未声明许可证 → REVIEW。
--   DENY 必须能回答"命中哪条规则、义务是什么"，否则等于不可解释的拒绝。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V11__license_policy.rollback.sql（手工执行）

CREATE TABLE IF NOT EXISTS license_policy (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  tenant_id BIGINT NOT NULL,
  license_id VARCHAR(64) NOT NULL,
  action VARCHAR(16) NOT NULL,
  obligation TEXT NULL,
  note VARCHAR(500) NULL,
  updated_by VARCHAR(120) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uk_license_policy (tenant_id, license_id),
  INDEX idx_license_policy_action (tenant_id, action)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
