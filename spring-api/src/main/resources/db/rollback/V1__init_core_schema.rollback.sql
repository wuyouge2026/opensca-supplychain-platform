-- V1 的回滚：删除核心业务表（**仅限空库/测试环境**）。
--
-- ⚠️ 破坏性：这是整套 schema 的地基，回滚等于清空业务数据。
-- 生产环境不要执行；确需重建请先导出备份，并配合 `docs/deploy/versioning-rollback-runbook.md`。
--
-- 删除顺序必须与建表顺序相反，并先解除外键依赖，否则会因外键约束失败。
-- 用 SET FOREIGN_KEY_CHECKS 化简依赖顺序，脚本结束务必恢复。

SET FOREIGN_KEY_CHECKS = 0;

DROP TABLE IF EXISTS system_config;
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS sbom_record;
DROP TABLE IF EXISTS report;
DROP TABLE IF EXISTS finding_retest;
DROP TABLE IF EXISTS finding_review;
DROP TABLE IF EXISTS finding;
DROP TABLE IF EXISTS scan_result;
DROP TABLE IF EXISTS scan_task;
DROP TABLE IF EXISTS asset;
DROP TABLE IF EXISTS supplier;
DROP TABLE IF EXISTS project;
DROP TABLE IF EXISTS workspace;
DROP TABLE IF EXISTS tenant;
DROP TABLE IF EXISTS sys_user;

SET FOREIGN_KEY_CHECKS = 1;
