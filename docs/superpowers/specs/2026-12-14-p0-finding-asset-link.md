# P0：风险与资产建立显式关联（`finding.asset_id`）

状态：**实施中**
日期：2026-12-14
来源：`docs/superpowers/specs/2026-12-14-full-flow-capability-assessment.md` §4.1

## 问题

`finding` 只有 `project_id` + `component_name` + `component_version`，没有 `asset_id`；
`asset` 有 `(project_id, name, version)`。二者只能靠字符串隐式对齐，导致：

- 「这个资产有哪些风险」不可靠（依赖名字写法一致）
- 无法做资产级风险聚合 / 重要性加权 / 资产级闭环跟踪
- 「围绕资产做供应链安全评估」这条方法论只在项目层级成立

## 实测依据（回填可行度）

| 事实 | 实测值 |
|---|---|
| `asset` 的 `(project_id, name, version)` 是否唯一 | **唯一**（重复组 0） |
| `finding` 总数 | 1675 |
| `component_name` 为空的 | **0** |
| `component_version` 为空的 | 881 |
| 精确匹配 `(project,name,version)` 命中 | **852** |
| 归一化（trim/lower）额外救回 | **0**（说明对不上的不是大小写问题） |
| 缺 version 且该项目内同名资产唯一 | 59（**零歧义**，可安全收窄匹配） |
| 缺 version 且同名资产有多条 | **0**（不存在需要猜的情况） |
| 无任何同名资产 | 764（配置/文件类发现，见下） |

**回填上限 911 / 1675（54%）**。其余 764 条是 `SHEEP.yaml`、`Cargo.toml` 这类**文件/配置级发现**
（semgrep / misconfig / 密钥扫描产出），本来就不对应某个组件资产。

## 设计

### `asset_id` 为可空，且 NULL 有明确语义

**NULL = 该发现不是组件级风险**（文件、配置、IaC、密钥等），或无法唯一归属到某个资产。
不为了让字段"看起来满"而猜一个资产——猜错会让资产风险画像出现假数据，比空着更糟。

### 关联规则（回填与入库共用同一套）

对一条 finding，按顺序尝试，**只在唯一命中时写 asset_id**：

1. 精确：`asset.project_id = finding.project_id AND asset.name = finding.component_name AND asset.version = finding.component_version`
2. 收窄（仅当 finding 缺 version）：`asset.project_id = project_id AND asset.name = component_name`，且该项目内**同名资产恰好 1 条**
3. 否则 → NULL

歧义（同名多条、无法确定）一律不写。

### 迁移 V26

```sql
ALTER TABLE finding ADD COLUMN asset_id BIGINT NULL AFTER project_id;
ALTER TABLE finding ADD KEY idx_asset (asset_id);
ALTER TABLE finding ADD CONSTRAINT fk_finding_asset FOREIGN KEY (asset_id)
  REFERENCES asset(id) ON DELETE SET NULL;
```

- `ON DELETE SET NULL`：删资产时风险不悬空（变成"非组件级"），也不会因外键阻止删资产
- 回滚脚本：删 FK → 删索引 → 删列（数据丢失，需在注释里写明并先备份）

### 代码

1. `FindingDto` 增加 `Long assetId`
2. `FindingService.listFindings` 支持按 `assetId` 过滤；行映射读 `asset_id`
3. ingest 的 INSERT 按上述规则解析 `assetId` 一并写入
4. `GET /findings?assetId=` 支持（供资产详情页用）
5. 前端资产详情页展示「该资产的风险」

## 验收

- [ ] V26 应用后：`asset_id` 非空 **911** 条，精确匹配 852 + 收窄 59
- [ ] 回填幂等（重跑不改变结果）
- [ ] 一条 `SHEEP.yaml` 类的配置发现，`asset_id` 保持 NULL（不是硬塞一个资产）
- [ ] 新增扫描入库后，组件类风险自动带 `asset_id`
- [ ] `GET /findings?assetId=` 只返回该资产的风险
- [ ] 删除某资产后，其关联风险 `asset_id` 变 NULL（FK SET NULL 生效）
- [ ] 既有测试全绿（后端 533+ / 前端 446+）
