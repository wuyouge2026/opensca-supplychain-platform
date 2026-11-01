# R-01：DepReach 可达性分析基准集（真实 Java 工程）

## 目的

量化「可达性分析」的真实质量——这是平台与 Snyk/Endor/Semgrep/悬镜对比的
**头号剩余差距（R-01）**。没有可复核的基准，就无法声称"可达性削减误报"。

## 结构

```
app/                    最小 Maven 工程（log4j-core 2.14.1）
  pom.xml
  src/main/java/com/bench/
    ReachablePath.java     期望 reachable：外部输入 → 日志 lookup（CVE-2021-44228）
    UnreachablePath.java   期望 unreachable：同依赖，纯常量日志
manifest.json            预期标签 + 前置条件 + 判定口径（两个用例全对才通过）
```

## 运行

```bash
# 前置：JDK 17+ 与 Maven（DepReach 需要编译出调用图）；容器内已带 depreach 模块
python scripts/qa/reachability_benchmark.py            # 本地默认路径
python scripts/qa/reachability_benchmark.py --dataset datasets/reachability-java
```

产物：`reachability-benchmark.{json,md}` —— 逐用例判定 + 收敛率。

## 判定口径

- DepReach 对每条漏洞发现给出 `reachability.{case: {is_reachable}}`；
- 与 manifest 的 `expected` 比对：`reachable/unreachable` 全部一致 → PASS；
- DepReach 不可用/无结论 → 记为 `no_conclusion`（不计对错，但必须在报告中显式出现，
  **不允许把"没测出来"算成"测对了"**）。

## 扩库方向（按优先级）

1. 增加更多 CVE 用例（Spring4Shell/CVE-2022-22965 的 callable 与 non-callable 变体）；
2. 增加"间接可达"（污点经两层封装后进入危险参数）；
3. JS 生态用例（DepReach 标注 partial，需要实测边界）；
4. 把基准跑进 CI（每次引擎升级必须出示前后对比）。

## 边界声明

- 本基准不证明全量正确性，只锁定「已知的两端样本不回退」；
- DepReach 对 JS 为 partial、Go/Rust/C# 不支持（见引擎语言矩阵）。
