-- AI Copilot 对话历史（V5）
--
-- 设计口径（详见审计报告 §11.30）：
-- 1) 可见范围：**仅本人**——查询一律同时限定 tenant_id 与 user_id；管理员默认也看不到他人对话；
-- 2) 数据最小化：只存消息文本与会话元数据（页面/资源类型/id），**不存上下文快照**，避免敏感数据多副本；
-- 3) 留存：expires_at 控制到期；写入时顺带清理本人过期会话；留存天数由
--    OPENSCA_COPILOT_RETENTION_DAYS 控制，设为 0 时不落库（等价于关闭历史）；
-- 4) 删除：删除会话即级联删除消息（外键 ON DELETE CASCADE），并提供"清空我的全部"。
CREATE TABLE copilot_conversation (
  id BIGINT NOT NULL AUTO_INCREMENT,
  tenant_id BIGINT NOT NULL,
  user_id BIGINT NOT NULL,
  username VARCHAR(80) NOT NULL,
  title VARCHAR(120) NOT NULL,
  page VARCHAR(200) NOT NULL DEFAULT '',
  resource_type VARCHAR(32) NOT NULL DEFAULT 'none',
  resource_id VARCHAR(64) NOT NULL DEFAULT '',
  message_count INT NOT NULL DEFAULT 0,
  expires_at TIMESTAMP NULL DEFAULT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_copilot_conv_owner (tenant_id, user_id, updated_at),
  KEY idx_copilot_conv_expires (expires_at)
);

CREATE TABLE copilot_message (
  id BIGINT NOT NULL AUTO_INCREMENT,
  conversation_id BIGINT NOT NULL,
  role VARCHAR(16) NOT NULL,
  content TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_copilot_msg_conv (conversation_id, id),
  CONSTRAINT fk_copilot_msg_conv
    FOREIGN KEY (conversation_id) REFERENCES copilot_conversation (id) ON DELETE CASCADE
);
