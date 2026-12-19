-- 制品 SHA-256 哈希留档（V38，P1：阶段门禁数据驱动判定）。
--
-- 为什么只加一列：
--   路线图（docs/superpowers/specs/2026-12-18-roadmap-final-no-third-party.md §二）的
--   阶段 7「可信验证」准出条件是「上传制品时计算 SHA-256 留档」。P0 的 dataSummary
--   如实降级为 null（无存储列可查，不伪造哈希）；本迁移补上存储本身。
--
-- 字段口径（与 ScanService 保持同一套）：
--   artifact_sha256 VARCHAR(64) NULL
--               上传/登记制品时由服务层计算的对象 SHA-256（64 位十六进制）。
--               repo 扫描（无上传制品）与扫描器回调不写——留档的只是「平台经手的制品」。
--
-- 为什么 NULL 而不是回填：
--   哈希只在上传时点计算（multipart 上传、预签名直传后的对象登记、Copilot 附件，
--   三条通道共经 storeScanArtifact / createObjectTask）。历史行留 NULL，由阶段 7
--   门禁评估时的惰性补算（ensureArtifactSha256：读 MinIO 流式算一次、落库、再判定）
--   补齐——迁移期批量读对象存储既慢又有失败面，不做。
--   历史数据哈希缺失（对象已被生命周期策略回收且从未补算）时，阶段 7 门禁给可读
--   文案「制品哈希未留档，请重新上传制品或等待补算」，用户重新上传即过。
--
-- 为什么不建索引：门槛只按「最近一次扫描任务」点查（id DESC LIMIT 1），无按哈希反查
--   的查询路径；加索引只增加写入成本。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V38__scan_task_artifact_sha256.rollback.sql（手工执行）

ALTER TABLE scan_task
  ADD COLUMN artifact_sha256 VARCHAR(64) NULL;
