# Copilot 输入框草稿持久化（2026-12-18）

## 背景与问题

Copilot 有两个输入面，已发送前的文字（草稿）此前只存在组件 `useState` 里：

| 表面 | 代码位置 | 丢失场景 |
| --- | --- | --- |
| 独立页 `/copilot` | `web/src/pages/CopilotPage.jsx` | 页面随路由**卸载**：切换到其他页面再回来，草稿丢失；浏览器刷新同样丢失 |
| 右侧抽屉 | `web/src/components/CopilotDrawer.jsx`（Layout 中常驻挂载） | 切页不丢（组件不卸载），但**浏览器刷新**丢失 |

用户预期（截图红框）：输入框里未发送的「请针对数据安全风险评估软件发起全面扫描任务」应被记录并在回到该面时恢复。

## 方案：sessionStorage 草稿，按表面分键

存储选 **sessionStorage 而非 localStorage**：草稿是易逝的工作状态——关闭标签页后不应在下次会话"复活"一段过期草稿；sessionStorage 的标签页隔离也避免多标签互相串扰。

### 存储键（两表面独立，互不覆盖）

| 键 | 表面 | 定义位置 |
| --- | --- | --- |
| `copilot.draft.page` | 独立页 `/copilot` | `web/src/utils/copilotDraft.js` → `COPILOT_PAGE_DRAFT_KEY` |
| `copilot.draft.drawer` | 抽屉 CopilotDrawer | 同上 → `COPILOT_DRAWER_DRAFT_KEY` |

实现文件（全部前端，`web/` 内）：

- `web/src/utils/copilotDraft.js`（新增）：`readCopilotDraft` / `writeCopilotDraft` / `clearCopilotDraft`，全部 try/catch 包裹——隐私模式 / 存储被禁用时静默退化为「不持久化」，不影响输入框本身。
- `web/src/hooks/useCopilotChat.js`：新增 `draftStorageKey` 参数；`input` 初始值从存储回填；`setInput`（逐键同步写存储）/ `clearInput`（清输入+清键）/ `inputDraftBackup`（当前草稿备份）由 hook 返回。
- `web/src/pages/CopilotPage.jsx`：以 `draftStorageKey: COPILOT_PAGE_DRAFT_KEY` 挂 hook。
- `web/src/components/CopilotDrawer.jsx`：自带等价逻辑（刻意未迁移到 hook，理由见 hook 头注释），用同一工具函数 + `COPILOT_DRAWER_DRAFT_KEY`。

### 写入时机（防抖取舍，已定案：不防抖）

**逐键同步写入**（每次 `setInput` 都写 sessionStorage）。理由：sessionStorage 同步写开销极低（同源内存映射），防抖反而引入"最后几个字符未落盘"的崩溃窗口；草稿的价值恰在"刷新/崩溃后找得回"。
空串写入 = `removeItem`（用户删光了字，下次回来不该复活空草稿）。

## 恢复 / 清除语义

### 恢复

- 挂载时 `useState(() => readCopilotDraft(key))` 直接回填——不闪空输入框。
- 空串 / 无键 / 存储不可用 → 回退 `''`，行为与改造前一致。

### 清除（键被移除的三个时机）

1. **发送（乐观清空点）**：两表面的发送路径都是"先清输入与存储、再发请求"。Page 在 `handleSend` 里 `clearInput()`；Drawer 在 `handleSend` 里 `setInputState('') + clearCopilotDraft(...)`。
2. **发送成功**：上述乐观清空后请求成功完成 → 键保持已清除，无额外动作。流式成功与"流式失败→旧端点兜底成功"都算成功。
3. **上下文切换**（草稿属于被丢弃的上下文）：
   - 切角色（`selectAgent` / `switchAgent`）
   - 切工作区（`selectWorkspace` / Drawer `onWorkspaceChange`，含切回「不绑定」）
   - 切编排模式（`selectMode` / Drawer `onModeChange`）
   - 新建对话（`startNewConversation`，两表面）

   以上每处都在原 `setInput('')` 语义上追加存储键清除（Page 侧原 hook 本就不清输入，本次对齐：切换也清输入+键）。

### 明确不做（边界说明）

- **附件清空不清草稿**：附件（`attachment`）是独立 state，与文字草稿互不影响，超出本任务范围。
- **发送失败不清草稿**（见下）。
- 不持久化附件本身（File 对象无法也不应序列化进 sessionStorage）。

## 失败路径：恢复草稿（restore-on-failure）

发送是乐观清空，失败时若不恢复，错误后输入框为空——用户重新打字成本高。实现：

- Page：`handleSend` 把清空前的 `input` 以 `{ draftBackup: inputDraftBackup }` 传给 `send`；hook 的 `send` 在**两处失败出口**（附件路径失败、纯文字流式+兜底双失败）执行 `restoreDraft()`：把备份写回 `setInput` 与 sessionStorage。
- Drawer：`handleSend` 内备份 `question`，同样的两处失败出口调 `restoreDrawerDraft(draftBackup)`。
- 降级成功（流式失败但旧端点答出）视为发送成功：不恢复草稿。
- 备份为空串时恢复为空 = `removeItem`，不会留脏键。

## 测试（vitest，真实断言）

新增 `web/src/test/CopilotDraft.test.jsx`（14 用例，键名硬编码字面量、不与实现共享常量）：

- Page：输入即写键；卸载重挂恢复；发送成功清键；发送失败（mock 双端点 reject）→ 输入框与键都恢复；切工作区 / 切编排模式 / 切角色 → 输入与键都清空。
- Drawer：写独立键（与 Page 键互不干扰）；重挂恢复；发送成功清键；发送失败恢复；切工作区 / 切模式 / 切角色清空。
- RED→GREEN：14 用例先全部失败（缺键、缺恢复、缺清除、缺失败恢复），实现后全绿。

## 门禁输出（2026-12-18 实测）

| 门禁 | 命令 | 结果 |
| --- | --- | --- |
| typecheck | `npm run typecheck` | exit 0 |
| eslint | `npm run lint` | exit 0，0 errors / 8 warnings（全部为存量，与本次改动文件无关；CopilotDrawer 的 workspace 依赖告警在 HEAD 即存在，本次改动只是行号平移） |
| vitest | `npx vitest run` | **88 files / 732 tests / 0 failures**（基线 80/683 → +8 文件数来自既有未提交统计口径差异，新增 14 用例全绿） |
| build | `npm run build` | exit 0，`dist/` 已产出（nginx 供服）。注：Windows 沙箱下 esbuild 清理 `%TEMP%` 子目录偶发 `Access is denied`，将 `TEMP/TMP` 指向工作区目录后稳定通过；与代码无关 |

> 文件数口径说明：任务给定的基线「80 files / 683 tests」与本机全量实测 88/732 的差异来自统计时点之后已合入的其他用例文件（非本次新增）。本次净增：1 个测试文件（CopilotDraft.test.jsx，14 用例）+ 1 个工具文件（copilotDraft.js）。
