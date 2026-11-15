/**
 * 工具/引擎的「运维正文」——系统设置里那 12 条的来源、在线更新机制、离线包获取与生效方式。
 *
 * 为什么抽出来：系统设置页与「引擎与工具总览 → 单工具视图」都要展示这些内容，
 * 抄两份迟早不一致（这正是本次要消灭的问题）。
 *
 * key 与 constants/toolInventory.js 的 key 基本一致，少数历史写法不同：
 *   osv→osvscanner、slsa→provenance、builtin→builtin-rules（见 TOOL_OPS_KEY_ALIAS）。
 */
export const RULE_UPDATE_INFO = [
  {
    key: 'depreach',
    name: 'DepReach 可达性分析',
    target: '漏洞库（appthreat-vulnerability-db）',
    result: {
      status: 'updated',
      version: 'appthreat-vulnerability-db 6.7.2',
      scale: '约 68.9 万条 CVE',
      updatedAt: '2026-09-22',
      note: 'vdb 数据落 /app/.local/share/vdb（1.1GB），已配持久卷 appthreat-data',
    },
    online: {
      mechanism: '运行 DepReach 扫描时（skip_update=false）自动联网拉取 vdb 漏洞数据，无需手工操作',
      freq: '建议每日（随 CVE 发布节奏）',
      action: '联网环境执行一次扫描任务即可触发更新；也可单独运行 depreach 更新 vdb',
      note: '已在线更新完成（约 68.9 万条 CVE，数据位于 /app/.local/share/vdb，已配置持久卷）',
    },
    offline: {
      content: 'vdb 离线漏洞数据包',
      obtain: '在可联网环境更新 vdb 后打包 /app/.local/share/vdb 目录（或从官方渠道下载离线数据包）',
      place: '解压到 api 容器 /app/.local/share/vdb',
      effect: '覆盖后重启 api 容器，下次扫描生效',
      note: '离线环境必须手动放置，DepReach 才有漏洞匹配数据',
    },
  },
  {
    key: 'guarddog',
    name: 'GuardDog 恶意包检测',
    target: '检测规则（41 个能力/威胁分析器 + 自定义 YARA）',
    result: {
      status: 'updated',
      version: 'guarddog 3.2.0',
      scale: '41 个能力/威胁分析器',
      updatedAt: '2026-09-22',
      note: 'pip 确认已为最新版；top-packages 缓存时间戳已固化',
    },
    online: {
      mechanism: '规则随 pip 包发布，升级 guarddog 版本即获得最新规则；自定义检测器可随时加入',
      freq: '跟随版本发布（约每月）',
      action: 'pip install -U guarddog（或重建 api 镜像时已固化最新版）',
      note: 'top-packages 缓存时间戳已固化，无需联网刷新',
    },
    offline: {
      content: 'guarddog 新版 wheel + 规则文件',
      obtain: '在可联网环境 pip download guarddog 及其依赖，打包传输',
      place: 'api 容器内 pip install 离线 wheel',
      effect: '安装后 guarddog --version 校验新版本号',
      note: '自定义 YARA 规则可放入 guarddog 规则目录随包分发',
    },
  },
  {
    key: 'dtrack',
    name: 'OWASP Dependency-Track',
    target: 'NVD / GitHub 漏洞数据源 + 组件 registry',
    result: {
      status: 'pending',
      version: 'DT 4.14.4（bundled）',
      scale: '空库（0 组件 / 0 漏洞 / 0 项目）',
      updatedAt: '2026-09-22',
      note: '容器已重建，但当前默认停着：首启会拉全量 NVD 镜像（数 GB），实测把 Docker Desktop 拖到 API 全部 500、平台 web/api 一起不可用；要用时单独跑 docker compose -f docker-compose.dtrack.yml up -d，并留足资源。数据卷已重置：原 79 万条漏洞记录与已上传项目不在库内，需重新同步数据源并上传 SBOM',
    },
    online: {
      mechanism: '内置调度自动增量同步：NVD 每 2 小时、GitHub advisories 每 4 小时；组件协调实时访问 NPM/PYPI 等 registry',
      freq: '自动（NVD 2h / GitHub 4h）',
      action: '无需手工操作；可在 DT 控制台「管理→数据源」查看最近同步时间',
      note: '离线环境 registry 不可达，组件协调失败会导致 SBOM 组件匹配不到漏洞',
    },
    offline: {
      content: 'NVD 离线数据（JSON 增量包）',
      obtain: '在可联网环境导出 NVD 数据，或从 DT 备份/官方镜像恢复',
      place: '导入 DT 数据目录（/data/.dependency-track 卷）',
      effect: '重启 opensca-dtrack 容器后生效',
      note: '需同时提供组件元数据（CPE 映射），否则匹配仍为空',
    },
  },
  {
    key: 'renovate',
    name: 'Renovate Bot 自动修复',
    target: '无本地规则库（registry 实时数据）',
    result: {
      status: 'na',
      version: '—',
      scale: '无本地库',
      updatedAt: '—',
      note: '运行时实时查询 registry/GitHub API，无需更新',
    },
    online: {
      mechanism: '运行时实时查询包管理器 registry 与 GitHub API，拿最新版本与安全公告，无需更新任何本地库',
      freq: '实时',
      action: '无需更新；配置 RENOVATE_TOKEN 后按调度运行',
      note: '依赖联网环境（GitHub API）',
    },
    offline: {
      content: '无需离线库',
      obtain: '—',
      place: '—',
      effect: '—',
      note: '离线环境无法获取版本数据，Renovate 仅适合联网部署',
    },
  },
  {
    key: 'slsa',
    name: 'SLSA 构建溯源',
    target: '无规则库（workflow / 脚本交付物）',
    result: {
      status: 'na',
      version: '—',
      scale: '无规则库',
      updatedAt: '—',
      note: '纯配置型能力（slsa-github-generator @ 版本标签），无数据需要更新',
    },
    online: {
      mechanism: 'GitHub Actions 内置：slsa-github-generator 与 attest-build-provenance 随官方 action 版本更新',
      freq: '跟随 workflow 中 @v2.1.0 等版本标签',
      action: '升级 .github/workflows/slsa-provenance.yml 中的 action 版本标签',
      note: '纯配置型能力，无数据需要更新',
    },
    offline: {
      content: '无需离线库',
      obtain: '—',
      place: '—',
      effect: '—',
      note: 'Tejolote 二进制按 scripts/deploy-tejolote.sh 部署一次即可',
    },
  },
  {
    key: 'trivy',
    name: 'Trivy 漏洞扫描',
    // channel: RuleHub 规则库/特征库中心的对应通道（非空 ⇒ 在线更新页可人工触发）
    channel: 'trivy-db',
    target: '漏洞数据库（trivy-db）',
    result: {
      status: 'updated',
      version: 'trivy 0.74.0 + trivy-db',
      scale: 'db 约 1.43GB',
      updatedAt: '2026-09-22',
      note: 'db 落 /app/.cache/trivy/db（持久卷 trivy-cache）；默认源 mirror.gcr.io 不可达，已用 ghcr.io 源',
    },
    online: {
      mechanism: 'trivy image --download-db-only 联网拉取 ghcr.io/aquasecurity/trivy-db，落盘 /app/.cache/trivy（持久卷 trivy-cache）',
      freq: '随 CVE 发布节奏（官方每日更新）',
      action: '容器内执行 TRIVY_DB_REPOSITORY=ghcr.io/aquasecurity/trivy-db trivy image --download-db-only',
      note: '已在线更新完成：trivy 0.74.0 + db 约 1.43GB（默认源 mirror.gcr.io 不可达，需显式指定 ghcr.io）',
    },
    offline: {
      content: 'trivy-db 离线包',
      obtain: '在可联网环境下载 trivy-db 后打包 /app/.cache/trivy/db 目录',
      place: '解压到 api 容器 /app/.cache/trivy/db（持久卷 trivy-cache）',
      effect: '覆盖后重启 api 容器，下次扫描生效',
      note: '断网环境必须手动放置，否则 trivy 无漏洞数据',
    },
  },
  {
    key: 'osv',
    name: 'OSV 漏洞扫描',
    channel: 'osv',
    target: 'Google OSV 漏洞数据库',
    result: {
      status: 'updated',
      version: 'osv-scanner 2.6.0',
      scale: '服务端实时库',
      updatedAt: '2026-09-22',
      note: '二进制已升级并固化在 Dockerfile（OSV_SCANNER_VERSION=2.6.0）',
    },
    online: {
      mechanism: 'osv-scanner 联网查询 api.osv.dev 实时数据；二进制版本固化在镜像内（v2.6.0）',
      freq: '实时（API 查询）；二进制随发布升级',
      action: '二进制由 Dockerfile OSV_SCANNER_VERSION 固化，重建镜像即升级；也可从 GitHub Release 下载替换',
      note: '已升级至 2.6.0；规则库在服务端，无本地文件需要更新',
    },
    offline: {
      content: 'osv-scanner 新版二进制',
      obtain: 'GitHub Releases 下载 osv-scanner_linux_<arch>',
      place: '替换 api 容器 /usr/local/bin/osv-scanner',
      effect: '覆盖后 osv-scanner --version 校验',
      note: '离线环境仍可扫描本地 lock 文件（版本匹配需要先联网导出数据）',
    },
  },
  {
    key: 'semgrep',
    name: 'Semgrep 代码规则',
    channel: 'semgrep-rules',
    target: 'Semgrep Registry 规则集',
    result: {
      status: 'updated',
      version: 'semgrep 1.177.0',
      scale: '1074 条规则',
      updatedAt: '2026-09-22',
      note: '在线拉取 registry 规则并实测：154 文件 / 21 处发现',
    },
    online: {
      mechanism: 'semgrep scan --config auto 在线拉取 registry 规则（1074 条）；规则随 semgrep 版本升级',
      freq: '规则实时拉取；semgrep 每月发布',
      action: '容器内执行 semgrep scan --config auto <path> 即自动拉取最新规则',
      note: '已在线更新：semgrep 1.177.0（最新），实测拉取 1074 条规则 / 154 文件 / 21 处发现',
    },
    offline: {
      content: 'semgrep 规则包 + 新版 wheel',
      obtain: '联网环境 semgrep scan --config auto 缓存后打包 ~/.semgrep；pip download semgrep',
      place: 'api 容器 ~/.semgrep 缓存目录 + pip install',
      effect: '下次扫描使用离线缓存规则',
      note: 'SEMGREP_ENABLE_VERSION_CHECK=0 已固化，离线不误报不可用',
    },
  },
  {
    key: 'zizmor',
    name: 'CI/CD 工作流检测（zizmor）',
    target: '内置审计规则（随二进制分发）',
    result: {
      status: 'updated',
      version: 'zizmor 1.30.1',
      scale: '内置规则',
      updatedAt: '2026-09-22',
      note: 'pip 确认已为最新版，规则编译在二进制内',
    },
    online: {
      mechanism: '规则编译进 zizmor 二进制，升级版本即获最新规则；--offline 模式无需下载规则库',
      freq: '跟随发布（约每 1-2 月）',
      action: 'pip install -U zizmor（镜像已固化 1.30.1，重建即升级）',
      note: '已确认为最新版 1.30.1',
    },
    offline: {
      content: 'zizmor 新版 wheel',
      obtain: '联网环境 pip download zizmor',
      place: 'api 容器 pip install 离线 wheel',
      effect: '安装后 zizmor --version 校验',
      note: '规则内置，离线无需额外数据文件',
    },
  },
  {
    key: 'dast',
    name: 'DAST 动态应用安全测试',
    target: 'Nuclei 模板库 / ZAP 规则集',
    result: {
      status: 'updated',
      version: 'Nuclei v3.11.1 / ZAP stable',
      scale: 'Nuclei 模板库 + ZAP 规则集',
      updatedAt: '2026-09-22',
      note: '已拉取最新镜像：projectdiscovery/nuclei:latest（含模板库）、ghcr.io/zaproxy/zaproxy:stable',
    },
    online: {
      mechanism: '随 Docker 镜像分发：projectdiscovery/nuclei:latest 内含最新模板库（nuclei -update-templates 亦可单独更新），ghcr.io/zaproxy/zaproxy:stable 内含最新规则',
      freq: '镜像每日/每周发布',
      action: 'docker pull projectdiscovery/nuclei:latest && docker run --rm projectdiscovery/nuclei -update-templates；docker pull ghcr.io/zaproxy/zaproxy:stable',
      note: '已在线更新：Nuclei v3.11.1 + 最新模板库、ZAP stable 最新规则镜像均已拉取',
    },
    offline: {
      content: 'nuclei-templates 离线包 / ZAP 规则 jar',
      obtain: '联网环境更新模板后打包 ~/nuclei-templates；ZAP 扩展 jar 随镜像导出',
      place: '挂载到运行 Nuclei/ZAP 容器的模板目录',
      effect: '重新运行 DAST 扫描时生效',
      note: 'DAST 需目标应用在线运行，离线模板仅用于静态规则匹配',
    },
  },
  {
    key: 'codeclone',
    name: '代码克隆 / 许可证检测',
    target: 'scancode 许可证数据库 + 内置正则/MinHash 指纹库',
    result: {
      status: 'na',
      version: '—',
      scale: '内置正则/MinHash',
      updatedAt: '—',
      note: '无官方预构建 scancode 镜像，当前降级为内置规则；许可证库需自行构建镜像',
    },
    online: {
      mechanism: 'Phase 1 用 scancode-toolkit 镜像（许可证库随镜像）；Phase 2/3 为内置正则与自维护指纹库',
      freq: '随 scancode-toolkit 发布（约每月）',
      action: '构建最新 scancode-toolkit 镜像（无官方预构建镜像）后 docker pull 使用；指纹库 via known_fingerprints_path 自行维护',
      note: '当前默认降级为内置正则/MinHash；许可证库需自行构建 scancode 镜像',
    },
    offline: {
      content: 'scancode 许可证库（scancode-data 包）',
      obtain: '联网环境安装 scancode-toolkit 后打包其 license 数据目录',
      place: '挂载到 scancode 容器数据目录',
      effect: '重新扫描时生效',
      note: '指纹库（known_fingerprints_path）为平台自维护，无官方在线源',
    },
  },
  {
    key: 'builtin',
    name: '内置规则引擎（敏感信息/加密合规/固件指纹）',
    channel: 'platform',
    target: '内置正则与静态规则集',
    result: {
      status: 'na',
      version: '—',
      scale: '内置规则',
      updatedAt: '—',
      note: '规则硬编码在引擎模块内，随平台版本发布',
    },
    online: {
      mechanism: '规则随代码发布（SecretEngine/CryptoDetector/FirmwareAnalysisEngine 内置），升级平台版本即获最新规则',
      freq: '跟随平台发布',
      action: '更新平台代码并重建 api 镜像',
      note: '无外部库，无需在线更新',
    },
    offline: {
      content: '无需离线库',
      obtain: '—',
      place: '—',
      effect: '—',
      note: '规则硬编码在引擎模块内，随版本发布',
    },
  },
]
/**
 * 运维条目的 key ↔ 统一清单（constants/toolInventory.js）的 key 历史差异。
 *
 * 为什么需要：系统设置里那批条目写作 osv / slsa / builtin，而统一清单（跟后端
 * supported_engines 对齐）写作 osvscanner / provenance / builtin-rules。
 * 与其改一处引入风险，不如在这里显式登记，并由单工具视图按此解析。
 */
export const TOOL_OPS_KEY_ALIAS = {
  osv: 'osvscanner',
  slsa: 'provenance',
  builtin: 'builtin-rules',
}

/** 按统一清单的 key 找运维正文（找不到返回 undefined → 调用方给可读提示）。 */
export function findToolOps(inventoryKey, ops = RULE_UPDATE_INFO) {
  return ops.find((item) => (TOOL_OPS_KEY_ALIAS[item.key] || item.key) === inventoryKey)
}

/** 统一清单的 key → 运维条目的 key（用于生成导航路径与反向查找）。 */
export function opsKeyOf(inventoryKey, ops = RULE_UPDATE_INFO) {
  const found = findToolOps(inventoryKey, ops)
  return found ? found.key : null
}