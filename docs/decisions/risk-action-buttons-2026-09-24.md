# 风险详情页「提交复核 / 发起复测」故障复盘（2026-09-24）

> 触发：用户报「提交复核失败」，并追问「发起复测功能键是否可用」。
> 结论：**两条链路都坏，且是两个彼此独立的根因**。修复后已在真实栈上用浏览器真点验证。

## 1. 现象

| 入口 | 用户看到 | 实际发生 |
|---|---|---|
| 「执行操作」卡片 → 提交复核 | 弹窗：`复核提交失败: Converting circular structure to JSON --> starting at object with constructor 'HTMLButtonElement' ... property 'stateNode' closes the circle` | 请求体里混进了 SyntheticEvent，序列化在浏览器端就炸了，**请求根本没发出去** |
| 「执行操作」卡片 → 发起复测 | 弹窗：`复测发起失败: 未预期的服务端错误`（HTTP 500） | 服务端审计明细拼装 NPE，`@Transactional` 整体回滚 |

## 2. 根因一：弹窗按钮裸绑定，点击事件被当成业务字段发出去

`web/src/pages/RiskDetail.jsx`：

```jsx
// 之前（da1fe80e 之前 handleReview 无参，事件参数被忽略，所以问题被掩盖）
const handleReview = async (status = reviewStatus) => { ... }
<Button onClick={handleReview}>提交复核</Button>   // ← 裸绑定：React 把 SyntheticEvent 传进 status
```

- 卡片上的「确认漏洞 / 标记误报」是 `onClick={() => handleReview('CONFIRMED')}`，传的是字符串 → 一直正常；
- 弹窗里的「提交复核」是裸绑定 → `status` 变成 SyntheticEvent，事件对象里挂着 DOM 节点与 React fiber（互相引用），`JSON.stringify` 直接抛 circular JSON。

**这是上一轮修复（`da1fe80e`）引入的回归**：那轮为了复用逻辑把 `handleReview` 改成带 `status` 参数，却让一个既有的裸绑定开始传事件。

修复（两层，缺一不可）：

1. 调用点改成显式：`onClick={() => handleReview()}`；
2. `handleReview` 只认字符串：`const nextStatus = typeof status === 'string' && status ? status : reviewStatus`，`comment` 同样归一为字符串。共享入口不再假设「第一个实参一定是枚举值」，同类事故从类型上堵死。

## 3. 根因二：`Map.of` 拒绝 null 值，审计拼装 NPE 让整个事务回滚

`spring-api/src/main/java/com/opensca/api/finding/FindingService.java`：

```java
// 之前
auditService.record("system", "RETEST_FINDING", "finding", String.valueOf(findingId),
    Map.of("scanTaskId", scanTaskId, "comment", comment != null ? comment : ""));   // ← scanTaskId 为 null 时 NPE
```

- 风险详情页与复核详情页两个入口**都发** `{"scanTaskId": null, ...}`（手动复测不指定扫描任务），
  而 `Map.of` 不允许 null 值 → `NullPointerException` → 方法上的 `@Transactional` 回滚 → 接口 500。
- 因为回滚，`finding_retest` 没写入、`finding.status` 也没改成 `RETESTING`——**「发起复测」从这个功能上线起就没有一次成功过**。

修复：改用允许 null 的 `LinkedHashMap`，缺什么记什么（审计明细如实保留 `scanTaskId: null`），不再要求调用方保证非空。

## 4. 验证（先证伪，再证真）

| 验证 | 命令/证据 | 结果 |
|---|---|---|
| 前端回归护栏 | `npx vitest run`（新增 4 条：弹窗提交必须是字符串 status、请求体不得含 `__reactFiber/stateNode/HTMLButtonElement`、复测体可序列化、取消确认不发请求） | **186 passed** |
| 护栏有效性（证伪） | 把代码改回裸绑定 + `status = reviewStatus` 后跑新用例 | 复现 `TypeError: Converting circular structure to JSON`，2 条失败 |
| 后端回归护栏 | `mvn -o test`（新增 3 条：无扫描任务仍落库写审计、带任务号记录任务号、备注为 null 不抛） | **215 tests / 0 failures** |
| 护栏有效性（证伪） | 把 `LinkedHashMap` 改回 `Map.of` 后跑新用例 | `NullPointerException`，2 条失败 |
| 接口级现场核对 | `POST /api/findings/547/retest`（`scanTaskId: null`） | 修复前 **500**（堆栈 `FindingService.submitRetest`），修复后 **200** + `status=RETESTING` + 复测记录落库 + 复测中心能查到 |
| 服务端防御 | `status` 传对象/数组/空串/null | 全部 **400**（不是 500），错误信息可读 |
| 浏览器实测 | 真点「提交复核」「发起复测」后查 nginx 访问日志与数据库 | `POST /api/findings/547/review → 200`、`POST /api/findings/547/retest → 200`；页面时间线出现新记录 |
| 现场回滚 | 删除本轮插入的 `finding_review`/`finding_retest` 行，`finding.status` 还原 `OPEN` | 已还原（审计 3 条按追加写原则保留，不做删除） |

## 5. 已知缺口：「发起复测」目前只是登记 + 改状态，没有真正的复测执行

全仓搜索 `RETESTING` 的结果：**只有写入方与展示方，没有任何消费者**。

- 写入：`FindingService.submitRetest` 插一条 `finding_retest(status='CREATED')` 并把 finding 置为 `RETESTING`；
- 展示：复测中心 `GET /api/findings?status=RETESTING`、复核中心计数、状态标签；
- 消费：**无**。没有 worker/调度去重跑该风险的检测，也不会自动回到 `OPEN`/`FIXED`。

所以现在点「发起复测」的语义是「登记一次人工复测请求」，闭环靠人工在复测中心/复核详情页提交结论（那条路径走的是 `/review`）。这与按钮名给人的预期（自动重跑）不一致，属于产品语义问题，需要决策后另行处理；本轮只修「点了报错」。

## 6. 同类风险清单（全量扫描结论）

- 审计明细 `Map.of(...)` 传可能为 null 的变量：全仓 19 处调用点逐一核对，**只有 `FindingService` 这一处可达**（检查表那几处的 `scanTaskId`/`projectId` 在 DTO 上有 `@NotBlank/@NotNull` 或走 `ps.setLong` 基本类型）。
- 裸 `onClick={handler}` 且处理函数**第一个参数是业务值**：全仓排查后**只有 `RiskDetail.jsx` 的 `handleReview`**；其余裸绑定的处理函数都是零参，传事件无副作用。
- 前端验收口径：点击类测试要同时断言「请求体可序列化」与「关键字面量是字符串」，只断言「请求发出去了」抓不到事件对象混入。

## 7. 复现与回归命令

```powershell
cd opensca/web        && npx vitest run src/test/RiskDetail.test.jsx
cd opensca/spring-api && mvn -o test -Dtest=FindingServiceRetestTest
# 接口级（需栈在跑）
python scripts/...  # 见本轮一次性脚本：POST /api/findings/<id>/retest with {"scanTaskId": null}
```
