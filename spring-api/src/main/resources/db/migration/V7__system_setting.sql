-- 系统运行配置（KV）：Token 有效期、审计日志开关等。
--
-- 为什么用 KV 而不是给每个配置项建列：系统设置项会随功能增减，KV 表可以避免
-- 每次加一项就改一次表结构；键位由 Java 侧白名单（SystemSettingsService）校验，
-- 不允许前端写入任意键或任意值。
CREATE TABLE IF NOT EXISTS system_setting (
  setting_key VARCHAR(64) NOT NULL,
  setting_value VARCHAR(255) NOT NULL,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (setting_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
