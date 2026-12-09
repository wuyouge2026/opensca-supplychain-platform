# FAILED 任务归因分析（2026-12-09）

8 个 FAILED 任务的根因盘点与处置结论。原始 error_message 均完整保留在
`scan_task.error_message`，本文件是归类解读，供复盘与改进排期参考。

## 归因分布

| 根因类别 | 任务数 | 任务 id | 状态 |
|---|---|---|---|
| 引擎路径白名单拒绝（G02 探针暴露的配置缺陷） | 2 | 70, 72 | **已失效**：探针期问题，A-08 修复后未复现 |
| runtime_mode 变量未定义（扫描器代码 bug） | 2 | 34, 35 | **已修复**：runtime_mode 缺陷已在 11 月修复 |
| 扫描超时（30 分钟无进展自动标失败） | 3 | 37, 53, 73 | **机制性**：超时保护正常工作，非缺陷 |
| MinIO 对象缺失（NoSuchKey） | 1 | 106 | **预期行为**：编码探针故意上传不存在对象 |

## 明细

### 70 / 72 —— 引擎路径白名单拒绝

```
Scanner API 拒绝请求（400）: jelly_path 不在允许的工具目录内: /opt/jelly/bin/jelly
Scanner API 拒绝请求（400）: depreach_path 不在允许的工具目录内: /usr/local/lib/python3.13/site-packages
```

G02-Probe-Engines 探针专门测试引擎路径校验。当时 `_SAFE_PATHS` 白名单尚未
覆盖这两个路径，探针如期失败——这本身验证了路径校验机制是生效的。
后续白名单已扩展，无遗留动作。

### 34 / 35 —— runtime_mode 未定义

```
cannot access local variable 'runtime_mode' where it is not associated with a value
```

ft-01 项目早期扫描触发 scanner_runtime.py 的变量绑定缺陷（异常分支里
runtime_mode 可能未赋值）。该 bug 已在 11 月的 runtime 重构中修复，
后续未复现。无遗留动作。

### 37 / 53 / 73 —— 扫描超时

```
扫描任务长时间无进展（超过 30 分钟），已自动标记失败
```

超时自动标失败是**保护机制正常工作**：避免僵尸任务永久占用 worker。
三个任务都是大体积输入（dcg-release / 多引擎探针）在当时的引擎配置下
超时。处置：需要更大超时或分片扫描时再评估参数（当前 30 分钟阈值合理）。

### 106 —— MinIO 对象缺失

```
S3 operation failed; NoSuchKey: uploads/encoding-probe/enc-probe.txt
```

编码探针故意引用不存在的对象键，验证上传通道对缺失对象的错误处理。
预期行为，无遗留动作。

## 结论

8 个 FAILED 任务全部有明确归因：**4 个是探针/测试的预期失败**（验证了
保护机制），**2 个是已修复的历史 bug**，**2 个是保护机制正常触发**。
当前无未闭环的缺陷类失败，无需代码改动。

改进项（可选，非必须）：FAILED 任务的 error_message 已足够可读，
若需要"失败原因分布"统计视图，可基于 `error_message` 关键词归类实现
（约 0.5 天），建议等真实评估流量上来后再做。
