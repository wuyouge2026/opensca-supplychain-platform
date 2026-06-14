# 运行时依赖追踪指南

> 文档版本: v1.0 | 2026-06-14

---

## 概述

运行时动态追踪用于检测应用程序在运行时动态加载的组件，
这些组件在静态扫描中无法被发现。

典型场景：
- **Java 反射加载** — `Class.forName()` 动态加载的类
- **JavaScript 动态 import** — `import()` 表达式加载的模块
- **Python 动态导入** — `__import__()` 或 `importlib.import_module()`
- **插件系统** — SPI/ServiceLoader 机制加载的第三方插件

由于运行时 Agent 自动采集对客户环境影响较大，
当前版本提供 **手动导入** 机制，客户可提供运行时依赖列表。

---

## 方式一：手动导入运行时依赖列表（推荐）

### 1. 准备依赖列表文件

创建 JSON 文件 `runtime_deps.json`：

```json
{
  "project_name": "my-spring-app",
  "runtime_components": [
    {
      "name": "cglib",
      "version": "3.3.0",
      "purl": "pkg:maven/cglib/cglib@3.3.0",
      "license": "Apache-2.0",
      "evidence": "Spring AOP 运行时动态代理"
    },
    {
      "name": "javassist",
      "version": "3.29.0",
      "purl": "pkg:maven/org.javassist/javassist@3.29.0",
      "license": "Apache-2.0",
      "evidence": "Hibernate 运行时字节码增强"
    },
    {
      "name": "lombok",
      "version": "1.18.30",
      "purl": "pkg:maven/org.projectlombok/lombok@1.18.30",
      "license": "MIT",
      "evidence": "编译时注解处理（实际运行时不需要）"
    }
  ]
}
```

### 2. 通过 API 导入

```bash
# 上传运行时依赖列表
curl -X POST http://localhost:8000/api/runtime-deps \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d @runtime_deps.json

# 响应示例
{
  "status": "accepted",
  "project_name": "my-spring-app",
  "components_imported": 3,
  "components": [
    {
      "name": "cglib",
      "version": "3.3.0",
      "source": "runtime",
      "risk_level": "unknown"
    }
  ]
}
```

### 3. 通过 CLI 导入

```bash
# CLI 导入运行时依赖
opensca-scanner runtime-deps import ./runtime_deps.json --project my-spring-app
```

---

## 方式二：Maven/Gradle 项目生成运行时依赖列表

### Maven 项目

使用 Maven 的 `dependency:tree` 插件列出所有依赖（含传递依赖）：

```bash
# 生成完整依赖树
mvn dependency:tree -DoutputFile=deps.txt

# 生成依赖列表（包含 scope=runtime）
mvn dependency:list -DincludeScope=runtime -DoutputFile=runtime-deps.txt
```

### Gradle 项目

```bash
# 列出所有依赖
gradle dependencies --configuration runtimeClasspath > deps.txt

# 生成 JSON 格式
gradle dependencies --configuration runtimeClasspath --info 2>&1 | \
  grep "^--- " | sed 's/^--- //' | while IFS=':' read name version; do
    echo "{\"name\":\"$name\",\"version\":\"$version\"}"
  done > runtime-deps.json
```

---

## 方式三：Java Agent 自动采集（实验性）

对于有条件部署 Agent 的环境，可使用轻量级 Java Agent 自动采集类加载信息：

### 1. 下载 Agent

```bash
# 使用 OpenSCA 提供的 Agent JAR
curl -LO https://github.com/opensca/runtime-agent/releases/latest/download/opensca-agent.jar
```

### 2. 启动应用时挂载 Agent

```bash
java -javaagent:opensca-agent.jar=output=/tmp/runtime-deps.json \
     -jar my-application.jar
```

Agent 会自动记录：
- 通过 `Class.forName()` 加载的类
- 通过 SPI 机制加载的插件
- 通过 URLClassLoader 加载的 JAR

### 3. 导入采集结果

```bash
# 将 Agent 生成的 JSON 导入到 OpenSCA
curl -X POST http://localhost:8000/api/runtime-deps \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d @/tmp/runtime-deps.json
```

---

## 运行时依赖 vs 静态扫描依赖

| 维度 | 静态扫描 | 运行时追踪 |
|------|---------|-----------|
| 覆盖范围 | 编译时声明的依赖 | 运行时实际加载的组件 |
| 发现类型 | 已知漏洞/许可证 | 同上 + 动态加载组件 |
| 误报率 | 中等（含未使用的依赖） | 低（实际加载的才报告） |
| 部署影响 | 无（离线扫描） | 低（Java Agent 挂载） |
| 推荐场景 | CI/CD 流水线 | 生产环境安全评估 |

## 将运行时组件纳入扫描

运行时组件导入后会自动进入资产库，标记 `source=runtime`。
在后续扫描中，这些组件将与静态发现的组件一起参与风险分析：

```
静态扫描组件 ─┐
               ├──→ 风险分析引擎 → 综合评估报告
运行时组件 ────┘
```
