-- 统一项目风险评分快照表（V29）。
--
-- 目标：把「计算即得」的项目统一评分（GET /api/projects/{id}/risk-score，技术 0.6 + 管理 0.4）
--   在每次计算后落一行快照，支撑历史趋势（GET /api/projects/{id}/risk-score/history）。
--   此前评分每次现算、不留痕：评分为什么变了（是修了漏洞还是填了检查表）无从回答。
--
-- 为什么不建 project 外键、删项目不级联删快照：
--   快照的价值恰恰在于它是**历史事实**——项目删除后，趋势里的历史评分仍是审计与复盘的
--   证据（"删除前它是什么风险水平"）；级联删除会把趋势拦腰截断。
--   孤儿快照无害：history 端点先按当前租户校验项目存在性，删掉的项目查历史返回 404，
--   数据留在库里只为审计可查，不进入任何用户视图。
--
-- 为什么 score / level / basis / 两维度分都落成列而不是只存 detail_json：
--   趋势折线只取这五个字段（排序、筛选都在列上做，索引 idx_prs_project 覆盖 project_id + computed_at），
--   逐行解析 JSON 的成本与脆弱性（结构演进后旧快照解析失败）都不值得；detail_json 只兜底
--   存完整响应载荷（technical 计数 + management 明细），供详情回看。
--
-- 为什么不落 basis = NONE 的快照：NONE 表示项目既无发现也无检查表评估——那是"没数据"，
--   不是"零风险"。把它画进趋势会让新项目在首次扫描前先出现一段虚假的"空谷"。
--   落库由服务层在 basis != 'NONE' 时执行（见 ProjectRiskScoreService#persistSnapshot）。
--
-- computed_at 默认 CURRENT_TIMESTAMP：落库时间即计算时间（评分是同步计算的，差值可忽略）。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V29__project_risk_score.rollback.sql（手工执行）

CREATE TABLE project_risk_score (
  id              BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id       BIGINT       NOT NULL,
  project_id      BIGINT       NOT NULL,
  score           DECIMAL(5,2) NULL,
  level           VARCHAR(32)  NULL,
  basis           VARCHAR(32)  NOT NULL,
  technical_score DECIMAL(5,2) NULL,
  management_score DECIMAL(5,2) NULL,
  detail_json     JSON         NULL,
  computed_at     TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_prs_project (project_id, computed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
