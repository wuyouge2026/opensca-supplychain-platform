-- Copilot 动作提案表（V24）。
--
-- 为什么单独建表，而不是让模型直接调业务接口：
--   模型的输出只是「建议」，参数必须先在服务端冻结成一行，用户点确认时执行的是这一行里的
--   快照，而不是重新生成一次——否则确认的瞬间模型可能已经改了参数（TOCTOU 越权/误操作）。
--   args_json 存规范化后的调用参数，preview_json 存用户看到的预览（目标列表/影响范围），
--   两者分开是因为预览会脱敏、截断，而执行必须拿到完整参数。
--
-- 为什么带 tenant_id + user_id，而不是只按 conversation_id 关联：
--   确认是**用户级**的一次授权，必须能独立校验「这个提案属于当前租户/当前用户」；
--   conversation_id 允许为 NULL（无会话的批量/脚本入口），授权判断不能依赖它。
--
-- 为什么 status 是 VARCHAR 而不是 TINYINT：
--   提案的生命周期（PENDING/CONFIRMED/EXPIRED/CANCELLED）会在排障和审计里被直接读到，
--   可读字符串省掉一层映射；取值集合由应用层约束，成本只是几字节。
--
-- 清理口径：expires_at 到期即视为不可确认（执行侧仍会再校验一次），
--   后台可按 idx_expires 定期物理删除过期行；executed_at 记录真正落库的时间。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V24__copilot_action_proposal.rollback.sql（手工执行）

CREATE TABLE copilot_action_proposal (
  id              VARCHAR(36) NOT NULL PRIMARY KEY,
  tenant_id       BIGINT      NOT NULL,
  user_id         BIGINT      NOT NULL,
  conversation_id BIGINT      NULL,
  action_id       VARCHAR(64) NOT NULL,
  args_json       JSON        NOT NULL,
  preview_json    JSON        NOT NULL,
  target_count    INT         NOT NULL,
  status          VARCHAR(16) NOT NULL DEFAULT 'PENDING',
  expires_at      TIMESTAMP   NOT NULL,
  executed_at     TIMESTAMP   NULL,
  created_at      TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_user_status (user_id, status),
  KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
