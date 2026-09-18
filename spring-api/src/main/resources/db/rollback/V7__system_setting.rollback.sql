-- V7 回滚：删除系统配置表（配置值会一并丢失，回滚到「全部取环境变量默认值」的状态）
DROP TABLE IF EXISTS system_setting;
