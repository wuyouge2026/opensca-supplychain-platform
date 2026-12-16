# 2026-12-16 CodeClone 误报治理（FP-CLONE-01）

## 背景（真实 DB 数据）

`finding WHERE source='code-clone'` 共 749 条（剔除 perf 项目 64 条），其中：

| rule_id 形态 | 数量 | 实质 |
|---|---|---|
| `CODE_CLONE_MPL_2_0` medium | 150 | 许可证头文件正则匹配被当作克隆上报（`match_type=license_header`） |
| `*_YAML`/`*_JSON` 等 info | 400+ | 结构雷同的纯配置文件互相判为"克隆"（PCB_YAML 74、POTRY_YAML 66、GARMENT_YAML 26、WATCH_YAML 26、PHONE_YAML 21、PUMP_YAML 20、COPPER_YAML 20 …） |

引擎自身注释早已记录教训：扫描 #90 产出 2,280 条 YAML 低价值"克隆"（`scancode_engine.py` P-01/Q-01 注释）；`_scan_license_headers` 是三阶段降级的最后兜底。每个 YAML 文件名都通过 `CODE_CLONE_{component_name.upper()}`（result_merger.py）变成了独立 rule_id，retest 按 componentName+ruleId 配对导致逐文件堆积。

## 口径决策（用户已拍板）

1. **许可证头匹配不是代码克隆**。许可证合规是 licenseCheck / license_resolver / scancode_license 链路的职责。
2. **纯配置文件默认不参与项目内克隆采样**（引擎已把它们降为第二梯队，仍挡不住洪水）。

## 变更清单（per match_type）

### `license_header` — 停止作为克隆上报
- `scancode_engine.py`：`enable_header_check` 默认值 `True → False`。默认配置下 Phase 3 不再运行，不产出 license_header 发现。
- opt-in（`enable_header_check=True`）仍可诊断定位许可证头，但 `inline_stages.CodeCloneStage.merge` 把这类结果**改判为 license 类别**，经新增的 `ResultMerger.merge_to_findings_license_header` 产出 `LICENSE_HEADER_MPL_2_0` 这类 rule_id（info 级，extra_data.source 仍为 `code-clone` 以保留引擎溯源）。
- `merge_to_findings_code_clone` 对 license_header 输入防御性跳过并告警，防止旧调用点复活。
- `analyze_mock` 移除 license_header 样例（2 条发现）。
- **许可证信号是否丢失**：`source='code-clone'` 流里丢失 `license_header` 信号（150 条 medium→0），但许可证信号整体**不丢失**——独立链路已覆盖：LicenseCheckRule（pipeline 组件级 SPDX，`enable_license_check` 默认 True）+ license_resolver（LICENSE 文件/registry/快照回填）+ scancode_license（scancode 文件级回填）。被删的是"同一份许可证文本被同时报为克隆+许可证"的重复信号；opt-in 诊断模式下改判后的 LICENSE_HEADER_* 仍能定位引用文件。
- 注：LicenseCheckRule 按**组件**匹配 SPDX，如果某文件只在文件头出现 MPL 文本而无对应组件/依赖清单，licenseCheck 不会为它生成发现——这正是 opt-in 诊断模式保留的价值（LICENSE_HEADER_* info 级、license 类别、不进 code_clone）。

### `intra_project_clone` — 纯配置文件默认剔除
- `scancode_engine.py`：新增 `CONFIG_ONLY_EXTENSIONS`（yaml/yml/json/xml/toml/cfg/conf/ini/properties/plist/env），`_collect_source_files` 在 `clone_include_config_files=False`（默认）时跳过这些扩展名——MinHash 指纹与头文件检查都不再采样纯配置文件。
- `clone_include_config_files=True` 恢复旧的第二梯队行为（诊断配置克隆用），阈值不变。
- 真源码（FIRST_CLASS_SOURCE_EXTENSIONS）阈值/采样不变：`minhash_threshold=0.6` 保持。

### `minhash_fingerprint` / `license` / `package_ref*` — 不变
- scancode Phase 1 输出与指纹库匹配路径未动。

## 预期发现量变化（同一语料估算）

- 749 条（剔除 perf 64）中：150 条 license_header + 400+ 条 YAML/JSON 配置克隆 = **~550+ 条（≈73%）直接消失**，实际收敛幅度取决于真实项目中纯配置文件占比（数据库口径 563/749 = 75%）。
- 保留：真实源码克隆（intra_project_clone/minhash_fingerprint/package_ref）行为与阈值完全不变。
- 夹具 A/B（8 个近样板 YAML + 1 MPL 头 JS + 2 个相同 .py）：
  - 旧参数（header on + config sampling on）：**29 条**（全部 intra_project_clone）
  - 新默认：**1 条**（clone_a.py ↔ clone_b.py，info）→ −97%
- 扫描器入口验证（ScanEngine.run，license_check=True + code_clone=True）：license_header→0；YAML→0；.py 克隆→1 条 CODE_CLONE_CLONE_A_PY（info）。

## 保留 / retest 语义

- 真源码克隆 rule_id 格式不变（`CODE_CLONE_{component_name}`，component_name 为克隆源文件名）。
- `CODE_CLONE_MPL_2_0` 等旧规则 id **不再新增**；DB 旧行保留原样（retest 按 componentName+ruleId 配对，旧发现保留其历史行）。
- 若启用诊断 opt-in，新发现走 `LICENSE_HEADER_*` 前缀，与旧 `CODE_CLONE_*` 不重叠——不会把旧 false positive 误配对成"已修复"。

## 测试

- 新增 `tests/test_codeclone_fp_fix.py`（10 个用例）：
  - license-header 默认关闭、opt-in 仍可诊断、mock 无 license_header；
  - 相似 YAML 默认 0 克隆（夹具用 opt-in 自校验夹具有效性）、opt-in 恢复、.py 克隆保留、collect 排除配置；
  - Stage 合并层：license_header 改判 license（LICENSE_HEADER_MPL_2_0）、混合输入分流正确。
- 调整（原测试编码了旧 bug 行为，按新口径改写）：
  - `test_scancode_engine.py`：analyze_mock 2 条；apache 头 opt-in-only；merge 基本用例改为 license_header 跳过 + 新增 merge_to_findings_license_header 用例；multiple 用例 1 条输出。
  - `test_scan90_process_fixes.py`：Q-01 两个 MPL 用例改 opt-in 模式；file_count_sampling 加默认排除配置 + opt-in 截断双断言。
- 全量回归：**2022 passed / 1 skipped / 0 failed**（基线 2021/1/0；+1 为 test_codeclone_fp_fix.py 收尾前的净增量）。

## 部署备注

- 三个改动文件已同步 `docker/api-deploy/rootfs/app/opensca_scanner/`（离线部署 overlay，`COPY rootfs/ /`）。用户重启容器（`docker build -f docker/api-deploy/Dockerfile.api-deploy -t opensca-scanner:latest .` + `docker compose up -d api`）后生效。
- 注：`inline_stages.py` 的 rootfs 副本在 a7d9f289（chore(deploy) 同步时跳过了 25 个历史差异文件）起就落后于 master，本次已一并同步到当前 HEAD+修复版——overlay 只会更接近 master，不引入回退。
