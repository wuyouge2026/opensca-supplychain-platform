# 技能包持久化 + 技能管理 UI（2026-12-19）

## 背景

- 技能包存储形态：`<skills-dir>/<name>/SKILL.md`（+ `scripts/`、`refs/` 附件），目录即真相源；
  默认路径 `copilot-skills` 相对容器工作目录 `/app` → `/app/copilot-skills`。
- 此前该目录在容器可写层（未挂卷）：`docker compose restart` 保留，但
  `docker compose build/up --force-recreate` 会**丢自定义技能**（只剩内置 4 个自动重部署）。
- 后端 `GET/POST/PUT/DELETE /api/ai/copilot/skills` 的 CRUD 早已就绪（创建/更新/删除 ADMIN 专属），
  但 `SkillsPage.jsx` 只读（只展示工具清单和检测引擎）——前端无法管理技能。

## 改动

### 1. 技能目录宿主卷挂载（docker-compose.yml）

`spring-api` 新增 bind mount：

```yaml
- ./data/copilot-skills:/app/copilot-skills
```

- 宿主目录 `data/copilot-skills/` 已从容器复制现有 4 个内置技能（dengbao-baseline-guide、
  finding-triage-playbook、license-compliance-playbook、platform-operations）。
- 镜像层里仍有内置技能（`ensureDefaultSkillsDeployed` 在目录缺失时落盘），挂卷后以宿主目录为准。
- 出问题恢复：`data/copilot-skills` 为空时服务自动重部署内置 4 个技能。

### 2. 技能管理 UI（SkillsPage + api/skills.js）

- 新增 `web/src/api/skills.js`：list / get / create / update / delete / upload（multipart），
  错误口径与 api/exceptions.js 相同（服务端中文消息 + status）。
- `SkillsPage.jsx` 新增「Copilot 技能包」区块：
  - 列表（名称、描述、valid 标记、文件/脚本计数）——所有登录用户可见；
  - 新建（对话框：技能名 + SKILL.md 全文，预填模板）、编辑（读取详情回填）、删除（直接调用）；
  - 上传技能包（multipart：SKILL.md 必填 + 可选附件）——缺 SKILL.md 时前置提示；
  - 创建/编辑/删除/上传按钮仅 ADMIN 可见（`usePermissions().isAdmin`；后端仍 AdminGuard 兜底）。
- 原有「智能体工具」「检测引擎」区块保持不变。

## 测试

- 新增 `web/src/test/SkillsPage.test.jsx`：6 用例（管理员列表+按钮、非管理员只读、新建、
  编辑回填、删除、上传缺 SKILL.md 前置拦截与正常上传）——6/6 通过。
- `capability.subpages.test.jsx` 补 `../api/skills` mock 与 `fetchCurrentUser` mock——14/14 通过。
- 前端全量：**94 files / 769 tests** 全绿；build 通过。

## 验证（真实容器）

- `docker compose up -d spring-api` 重建后挂载生效（`./data/copilot-skills:/app/copilot-skills`），
  `GET /api/ai/copilot/skills` 返回 4 个技能。
- 通过 API 创建测试技能 → 宿主目录出现文件 → 重建容器后仍在 → 删除。
