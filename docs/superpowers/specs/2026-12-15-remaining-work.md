# 上一轮修复后的剩余工作清单

日期：2026-12-15
依据：P0/P1/P2/P3 实施后的实测复核（不是推断）

---

## A. 合规能力的实质缺口（最该先处理）

### A1. 两个来源的同 id 控制项内容完全不同（最高风险）

`/compliance/controls` 有两条取数路径，**返回的 8.1.x 是两套不同的东西**：

| id | 无参（`dbd_mapping.yaml`，等保通用要求） | `?baseline=dbll_v2`（`compliance_baselines.json`，供应链子集） |
|---|---|---|
| 8.1.1 | **身份鉴别**（登录用户身份标识与鉴别） | **供应链安全策略**（制定供应链安全管理制度） |
| 8.1.2 | **访问控制**（用户和数据访问控制） | **供应商选择**（供应商安全评估） |
| 8.1.3 | **安全审计**（审计功能与记录） | **组件安全检测**（漏洞与恶意代码检测） |
| 8.1.4 | **入侵防范**（恶意代码与攻击） | **漏洞管理** |
| 8.1.5 | **数据完整性**（传输/存储完整性） | **许可证合规** |
| 8.1.6 | **剩余信息保护** | **供应链连续性** |

- id 集合相同，但 name / description / severity / evaluation_items / related_rules **全不同**
- 判定口径也不同：YAML 的 related_rules 是 `MALICIOUS`/`CN_VULN`…，JSON 的是 `SOURCE_RISK`/`PROVENANCE`…
- 后果：同一扫描任务，用「无参」与用「`?baseline=dbll_v2`」查，**合规结论会不同**
- 前端现在默认选 `dbll_v2`（JSON），而老调用方不传参数拿到 YAML —— 两边看到的是"同一个 8.1.x"但内容不是一回事

**建议**：明确两套的身份——YAML 是「等保 2.0 通用要求子集」，JSON 是「供应链安全专项」。
给它俩不同的基线 id（如 `dengbao_general` / `supply_chain_2`），都进 `baselines` 列表；
**不要**让"无参"与"显式 dbll_v2"代表不同标准。这是把标准说清楚的问题，不是代码 bug。

### A2. 合规详情页 `ComplianceDetail.jsx` 是纯 mock

实测：`mock=2`、`request=0`、`useEffect=0` —— **从不取数**，永远显示写死的
「8.1.4 入侵防范 / 严重 / 不符合 / 匹配 MALICIOUS_001…」。

**建议**：接 `/compliance/controls?baseline=` + `/compliance/check/{scanTaskId}`，或先移除该入口。

### A3. `/compliance/check` 对历史扫描任务 404

实测：对已完成任务 `scan_task.id=107` 调 `/compliance/check/107` → Spring 映射出 scanner 任务 id 后，
scanner 返回 **404「扫描服务未找到对应资源」**。

**含义**：合规检查依赖扫描服务的临时结果存储，**历史扫描无法重跑合规评估**。
如果评估服务要能"对过去某次扫描出合规报告"，这条必须先解决（结果持久化或从 finding 重算）。

---

## B. 上一轮明确遗留的小项

| # | 事项 | 现状/依据 |
|---|---|---|
| B1 | **检查表模板仍 1 套**（105 项 / 31 分区） | P1 的另一半；需业务方提供 docx（`/import/preview` + `/import/commit` 机制已备） |
| B2 | **`report` 无 `project_id`** | P2「报告关联口径」未做；当前 `/reports` 只能按 `scanTaskId` / `customerId` 过滤 |
| B3 | **`asset` 无 `(project_id, name, version)` 唯一约束** | P0 的回填规则靠代码判唯一；DB 层只有 PRIMARY。加约束前需先清重复数据 |
| B4 | **`provenance` 声明矛盾** | `kind: 'platform'`（不参与扫描）却 `emits: ['provenance']`；它确实产出 3 条 finding |
| B5 | **P0 性能口径** | 入库每条 finding 最多 2 次资产查询（当前量级可接受，量大时成 N+2 往返） |
| B6 | **`resolveAssetId` 只捕 `DataAccessException`** | 换 PostgreSQL 需改事务边界（实现者 concern） |
| B7 | **`guarddog` 已标 pending** | 引擎未接入编排；要么接 GuardDogEngine，要么从 `supported_engines` 移除 |

---

## C. 评估报告里「明确不具备」的能力（产品级，不在上一轮范围）

| 能力 | 现状 |
|---|---|
| 资产级风险画像与闭环跟踪 | P0 只做了 `finding.asset_id` 关联 + `?assetId=` 过滤；**没有资产风险画像页面**，也没有"该资产风险是否闭环"的跟踪 |
| 供应商量化评分模型 | 有供应商中心，无评分 |
| 自动修复 | `自动修复` 是平台能力说明，未接入扫描 |
| 多租户客户自助门户 | 有租户隔离，无客户侧入口 |
| 多标准模板库 | 检查表 1 套 |
| 等保完整合规判定 | 见 A1/A3：两套 8.1.x 内容不同 + 历史扫描无法重跑 |

---

## D. 技术债

- **离线部署副本靠人手同步**：上一轮同步了「覆盖 27 + 新增 140」个文件；没有自动化机制，下次改 scanner 仍会漂移
- **引擎勾选 ∧ 检测开关是 AND**：勾了 `provenance` 但没开「来源证明检查」开关，仍然不跑（UI 已标注，未做联动）
- **`/findings/stats`**：前端死函数已删；后端本来就没有该端点（现状是"没有 stats 聚合"，若将来要做统计卡需另加）

---

## 建议顺序

1. **A1（把两套 8.1.x 分清楚）** —— 合规结论不能有两套口径，这是可信度问题
2. **A2（详情页 mock 接真实数据）** —— 展示假数据对外不可接受
3. **A3（历史扫描无法做合规检查）** —— 决定"评估服务能不能复盘"
4. B2（报告按项目查）、B1（模板，取决于业务方给 docx）
5. B3（资产唯一约束）、B4（provenance 声明）
6. D（同步自动化）
