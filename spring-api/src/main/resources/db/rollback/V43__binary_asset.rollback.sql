-- 回滚 V43：移除二进制制品分析历史表。
-- 人工执行，Flyway 不会自动运行。
DROP TABLE IF EXISTS binary_asset;
