# 二进制指纹采集报告（种子样本）

- 采集时间：2026-09-20T09:33:14Z　目标数：113　耗时：65.1s
- 产出：**89 条记录 / 5004 个指纹文件**，归档合计 275.9MB，跳过 24 项

> **这是种子样本，不是生产指纹库**。生产级全量库由 libpack 的 `platform/binary-fingerprints/` 分发；
> 引用本样本时必须在同一份报告里给出匹配器的**未识别比例**，不得只展示命中项。

## 分组覆盖

| 生态 | 记录 | 指纹文件 | 归档体积 |
|---|---|---|---|
| maven | 29 | 4638 | 65.6MB |
| npm | 24 | 94 | 93.4MB |
| pypi | 36 | 272 | 116.9MB |

## 跳过明细（不静默丢弃）

| 目标 | 原因 |
|---|---|
| npm sharp@0.33.5 | no_fingerprint_files |
| npm bcrypt@5.1.1 | no_fingerprint_files |
| npm better-sqlite3@11.3.0 | no_fingerprint_files |
| npm sqlite3@5.1.7 | no_fingerprint_files |
| npm canvas@2.11.2 | no_fingerprint_files |
| npm keytar@7.9.0 | no_fingerprint_files |
| npm re2@1.21.4 | no_fingerprint_files |
| npm node-pty@1.0.0 | no_fingerprint_files |
| npm libxmljs2@0.35.0 | no_fingerprint_files |
| npm snappy@7.2.2 | no_fingerprint_files |
| npm @parcel/watcher@2.4.1 | no_fingerprint_files |
| npm grpc@1.24.11 | no_fingerprint_files |
| npm @prisma/engines@5.20.0 | no_fingerprint_files |
| npm onnxruntime-node@1.19.2 | archive_too_large: 66.7MB > 25.0MB |
| npm esbuild@0.23.1 | no_fingerprint_files |
| npm @swc/core@1.7.26 | no_fingerprint_files |
| npm axios@1.7.7 | no_fingerprint_files |
| pypi scipy@1.14.1 | archive_too_large(declared): 39.0MB > 25.0MB |
| maven io.netty:netty-transport-native-epoll@4.1.112.Final | no_fingerprint_files |
| maven org.rocksdb:rocksdbjni@9.4.0 | archive_too_large(declared): 66.9MB > 25.0MB |
| maven io.netty:netty-tcnative-boringssl-static@2.0.65.Final | no_fingerprint_files |
| npm hiredis@1.1.0 | resolve_failed: HTTPError: HTTP Error 404: Not Found |
| npm sqlite@5.1.1 | no_fingerprint_files |
| npm @napi-rs/canvas@0.1.51 | no_fingerprint_files |

## 覆盖边界（为什么有些组件没进来）

| 跳过类型 | 数量 | 含义 |
|---|---|---|
| no_fingerprint_files | 20 | 制品内没有二进制/字节码：多是安装时另下预编译产物（prebuild-install/node-pre-gyp），或把二进制放在可选平台子包 |
| archive_too_large(declared) | 2 | 按 HEAD 声明体积预判超限，未下载 |
| archive_too_large | 1 | 归档实测超过体积上限 |
| resolve_failed | 1 | registry 元数据里找不到该版本/坐标 |

> 注意：跳过里 18 项是 npm 的「制品内无二进制」。npm 生态的预编译产物通常由安装脚本另行下载，或放在 `*-linux-x64-*` 这类可选平台子包中——**这类组件的二进制无法用「主包指纹」覆盖**。后续要么把采集目标扩展到平台子包，要么在匹配器里对这些包明确输出「无指纹可用」而不是计入未识别，否则未识别比例会被系统性高估。

## 复核方式（契约红线）

每条记录都带 `sourceUrl` + `fetchedAt` + `archiveSha256`：重新下载 `sourceUrl`，
校验归档 sha256 是否一致，再解包比对文件级 sha256，即可独立验证本样本未被篡改、未被构造。
