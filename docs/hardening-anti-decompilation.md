# 防反编译加固说明（Anti-Decompilation Hardening）

- 时间：2026-11-01 ｜ 适用：OpenSCA 供应链安全评估平台交付制品
- 性质：**提高逆向门槛**——没有不可逆的防护；确定性攻击者总能还原语义（详见 §4 边界）

## 1. 已实施的措施

### 1.1 Python 扫描引擎（主 IP 载体）—— 字节码化交付 ✅

| 项 | 说明 |
|---|---|
| 措施 | 交付镜像内 `python -OO -m compileall -b` + 删除全部 `.py` 源码 |
| 效果 | ①交付物无 .py 源码；②`-OO` 剥离 docstring 与 assert（内部提示词、校验逻辑不留原文）；③导入与语义不变 |
| 验证 | 机制级：编译→删源→导入→语义断言全过（`verify_bytecode_only`）；镜像构建 RUN 内置 import 自检 |
| 开关 | Dockerfile `ARG HARDEN_PYTHON`（默认 true；开发 bind-mount 场景不生效，不影响开发） |
| 位置 | `Dockerfile`「防反编译加固」RUN 块 |

### 1.2 Java spring-api —— hardened 交付 profile ✅

| 项 | 说明 |
|---|---|
| 措施 | `mvn package -Phardened`：`-g:vars` 编译（保留局部变量表与 `-parameters`，**剥离 SourceFile 与 LineNumberTable**） |
| 效果 | 反编译输出丢失原始文件名与行号映射，还原代码的可读性与可追溯性显著下降；Spring 6.1 参数名发现不受影响 |
| 验证 | `-Phardened` 构建后 ScanService.class 实测 SourceFile/LineNumberTable 双消失、LocalVariableTable 保留；264 测试全绿 |
| 开关 | Maven profile `hardened`（交付构建用；日常开发用默认 profile 保留完整调试信息） |
| 踩坑记录 | `debug=false` 只是不传 `-g`，javac 默认仍产出 SourceFile/LineNumberTable——必须显式 `debuglevel=vars`（-X 抓 javac 参数确认） |

### 1.3 前端 ✅（既有）

`vite build` 未开启 sourcemap（dist 实测 0 个 .map 文件）——原始 .vue/.jsx 不可由产物还原；代码已经压缩混淆。

### 1.4 其他

- 交付镜像不含 `.env`（运行期注入）；
- ScanCode 引擎调用改传**最小环境变量**（scancode 异常时会打印完整 os.environ，此前可能把 JWT secret/内部凭据带进日志——已修复并测试）；
- 规则库/指纹库（cn_vuln_db、binary-fingerprints 等）为明文 JSON —— 属**数据资产保护**范畴，需授权/联网校验架构，见 §4。

## 2. 启用方式（交付构建）

```bash
# Python 侧：默认启用（HARDEN_PYTHON=true），无需动作
docker build -f Dockerfile -t opensca-scanner:latest .

# Java 侧：交付构建
cd spring-api && mvn clean package -Phardened
```

## 3. 有效性评估（对照常见逆向手段）

| 手段 | 加固前 | 加固后 |
|---|---|---|
| JD-GUI/CFR 反编译 Java | 全可读 + 原文件名 + 行号 | 逻辑可读但**无文件名/行号**（对照原仓库定位成本显著上升） |
| 反汇编 .pyc | 读 .py 源码 | 3.13 字节码（现役反编译器基本不支持 3.11+）+ docstring/assert 已剥离 |
| Web 产物还原 | — | 本就无 sourcemap（压缩+混淆） |
| 敏感字符串搜索 | 源码/字节码内明文 | docstring 剥离；凭据本就走环境变量 |

## 4. 边界与更强方案（如实声明）

1. **Python 字节码可被反汇编**（dis 模块原生支持）——字节码化挡"直接读源码"，挡不住"耐心逆向"。更强：**Cython/Nuitka 编译为原生 .so**（真实反编译成本极高）或商业 PyArmor；建议对 scoring/rules/ai 等 IP 密集模块分批引入。
2. **Java 未做名称混淆**：ProGuard 免费版可改名，但 Spring 全链路反射（MVC/JPA/Jackson/Flyway）需庞大 keep 规则，误配置风险 > 收益。若需，建议商业方案（Allatori/Zelix）+ 完整回归。
3. **规则库/模型为明文数据**：防拷贝需要授权服务器/在线校验架构（附带可用性代价），属产品决策。
4. **部署形态提示**：当前开发环境 bind-mount 宿主源码（ro）——加固只作用于**交付镜像**；交付给客户前确认不带宿主源码目录。
5. **凭据轮换提醒**：本会话中 scancode 异常曾把测试环境 JWT secret/内部 token 打进日志（已修最小 env 根因）。该测试环境凭据建议轮换后再复用。

## 5. 验证命令汇总

```bash
# Python 机制
python .agents/.../verify_bytecode_only.py        # 编译→删源→导入→语义→docstring 剥离

# 镜像
docker build -f Dockerfile .                       # 观察 HARDEN_PYTHON 日志行

# Java
cd spring-api && mvn clean package -Phardened
python -c "import zipfile; d=zipfile.ZipFile('target/spring-api-0.1.0.jar').read('BOOT-INF/classes/com/opensca/api/scan/ScanService.class'); print(b'ScanService.java' in d, b'LineNumberTable' in d)"   # 期望 False False
```
