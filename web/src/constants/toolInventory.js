/**
 * 引擎与工具的「唯一清单」——前端侧真相表。
 *
 * 背景：同一个工具在四处各有一份清单，数量与名字都不一致，后果是"导航里点进去没内容"
 * 或"后端有、界面看不见"。本文件把四处对齐成一张表，并让页面把**对不上的地方**显式列出来。
 *
 * 四处依据（改动时要同步这里）：
 *   1. 后端外部引擎：opensca_scanner/service/scanner_models.py:14 的 supported_engines
 *   2. 扫描结果分块：web/src/components/EnginePanels.jsx 的 ENGINE_SOURCES
 *   3. 结果来源串：各 core/engines/*_engine.py 与 core/rules/*.py 写进 finding.extra_data.source 的值；
 *      没写 source 时结果侧会按 rule_id 前缀兜底（EnginePanels.findingSource：按 -_: 切分取第一段）
 *   4. 独立正文：web/src/pages/SystemSetting.jsx 的工具条目（12 条，含在线更新/离线包）
 *
 * 注意：前端拿不到后端 /internal/scanner/capabilities（需内部凭据，nginx 也不代理），
 * 所以这份清单是**声明式**的，第 1 条改了必须同步这里——总览页会把它与第 2~4 条对照。
 */

/** 后端 supported_engines（scanner_models.py:14，8 个）。 */
export const BACKEND_ENGINES = [
  'opensca',
  'trivy',
  'semgrep',
  'depreach',
  'osvscanner',
  'jelly',
  'guarddog',
  'ai_malicious',
]

/** 结果分块声明（EnginePanels.ENGINE_SOURCES 的镜像，供总览页做对照）。 */
export const RESULT_PANELS = [
  { source: 'osv-scanner', label: 'OSV 漏洞库' },
  { source: 'trivy', label: 'Trivy（依赖/容器）' },
  // 去重会把多引擎命中的同一条 finding 合并成 "A+B" 形态 source（见 scan_engine 去重逻辑），
  // 不声明它，结果页就会多出一个裸块——库里实测已有 56 条 osv-scanner+trivy。
  { source: 'osv-scanner+trivy', label: '多引擎一致命中（OSV + Trivy）' },
  { source: 'semgrep', label: 'Semgrep（代码）' },
  { source: 'secret-builtin', label: '密钥/凭据泄露' },
  { source: 'depreach', label: '可达性分析 depeReach' },
  { source: 'jelly', label: 'Jelly 静态分析' },
  { source: 'guarddog', label: 'GuardDog 恶意包检测' },
  { source: 'ai_malicious', label: 'AI 恶意包判定' },
  { source: 'provenance', label: '来源证明 SLSA/in-toto' },
  { source: 'code-clone', label: '代码克隆检测' },
  { source: 'container', label: '容器配置检查' },
  { source: 'cicd', label: 'CI/CD 检查' },
  { source: 'lifecycle', label: '组件生命周期 EOL' },
  { source: 'activity', label: '维护活跃度' },
  { source: 'iast', label: 'IAST 运行时' },
  { source: 'fuzzing', label: '模糊测试' },
  { source: 'dast', label: 'DAST 动态扫描' },
  { source: 'nuclei', label: 'DAST · Nuclei' },
  { source: 'zap', label: 'DAST · OWASP ZAP' },
]

/**
 * 统一清单。
 *
 * kind：engine（参与扫描编排）/ detector（内置检测器，随扫描跑但不是外部引擎）
 *       / platform（平台级能力，不参与本项目扫描）
 * backendEngine：对应 BACKEND_ENGINES 的 key（null = 不在外部引擎编排里）
 * emits：实际产出的 finding 来源串（**已核对源码**；空数组=未产出该口径的来源）
 * panels：对应的结果分块 key（EnginePanels 的 source）
 * expectsPanel：是否**应该**有结果分块。false 表示"设计如此/已声明不覆盖"，总览页不再当成问题
 * docs：独立正文出处（'settings'=系统设置的工具条目；能力卡正文已内置在统一工具页里，不再单列）
 * nav：导航入口（本期只有 5 项平台能力挂了）
 */
export const TOOL_INVENTORY = [
  {
    key: 'trivy',
    name: 'Trivy 漏洞扫描',
    navLabel: 'Trivy',
    nav: '/tools/trivy',
    kind: 'engine',
    backendEngine: 'trivy',
    emits: ['trivy', 'osv-scanner+trivy'],
    panels: ['trivy', 'osv-scanner+trivy'],
    docs: ['settings'],
    status: 'ready',
  },
  {
    key: 'semgrep',
    name: 'Semgrep 代码规则',
    navLabel: 'Semgrep',
    nav: '/tools/semgrep',
    kind: 'engine',
    backendEngine: 'semgrep',
    emits: ['semgrep'],
    panels: ['semgrep'],
    docs: ['settings'],
    status: 'ready',
  },
  {
    key: 'depreach',
    name: 'DepReach 可达性分析',
    kind: 'engine',
    backendEngine: 'depreach',
    emits: ['depreach'],
    panels: ['depreach'],
    docs: ['settings'],
    navLabel: '可达性分析',
    nav: '/tools/depreach',
    status: 'ready',
  },
  {
    key: 'osvscanner',
    name: 'OSV 漏洞扫描',
    navLabel: 'OSV',
    nav: '/tools/osvscanner',
    kind: 'engine',
    backendEngine: 'osvscanner',
    emits: ['osv-scanner', 'osv-scanner+trivy'],
    panels: ['osv-scanner', 'osv-scanner+trivy'],
    docs: ['settings'],
    status: 'ready',
  },
  {
    key: 'jelly',
    name: 'Jelly 静态分析',
    kind: 'engine',
    backendEngine: 'jelly',
    emits: ['jelly'],
    panels: ['jelly'],
    docs: [],
    status: 'ready',
  },
  {
    key: 'guarddog',
    name: 'GuardDog 恶意包检测',
    kind: 'engine',
    backendEngine: 'guarddog',
    emits: ['guarddog'],
    panels: ['guarddog'],
    docs: ['settings'],
    navLabel: '恶意包检测',
    nav: '/tools/guarddog',
    status: 'ready',
  },
  {
    key: 'ai_malicious',
    name: 'AI 恶意包判定',
    kind: 'engine',
    backendEngine: 'ai_malicious',
    emits: ['ai_malicious'],
    panels: ['ai_malicious'],
    docs: [],
    status: 'ready',
    note: '已在 core/rules/ai_malicious.py 显式写 source（不写会被兜底成 ai，因为 AI_MALICIOUS 在下划线处被切断）。',
  },
  {
    key: 'opensca',
    name: 'OpenSCA（核心 SCA）',
    kind: 'engine',
    backendEngine: 'opensca',
    emits: [],
    panels: [],
    expectsPanel: false,
    docs: [],
    status: 'pending',
    note: '运行时判定：容器内 /opt/opensca/bin/opensca-cli 目前是几 KB 的占位 shim（非真实 Go 二进制），'
      + '扫描会走 demo 数据并在结果里登记降级（见 capabilities.engines 的 real 字段）。'
      + '放入真实 CLI 或设置 OPENSCA_CLI_PATH 后即恢复 ready。组件清单进 SBOM；'
      + '漏洞由其它引擎与 Pipeline 规则产出，本身不单独分块是设计如此。',
  },
  {
    key: 'secret',
    name: '密钥/凭据泄露',
    kind: 'detector',
    backendEngine: null,
    emits: ['secret-builtin'],
    panels: ['secret-builtin'],
    docs: ['settings'],
    docsVia: 'builtin-rules',
    status: 'ready',
    note: '密钥规则属内置规则引擎，正文并入该条目，不单开入口。',
  },
  {
    key: 'provenance',
    name: 'SLSA 构建溯源',
    kind: 'platform',
    backendEngine: null,
    emits: ['provenance'],
    panels: ['provenance'],
    docs: ['settings'],
    navLabel: '构建溯源',
    nav: '/tools/provenance',
    status: 'configured',
    note: 'provenance_engine 的 source 原为 provenance-builtin，已统一为 provenance（与分块一致）。',
  },
  {
    key: 'codeclone',
    name: '代码克隆 / 许可证检测',
    navLabel: '代码克隆',
    nav: '/tools/codeclone',
    kind: 'detector',
    backendEngine: null,
    emits: ['code-clone'],
    panels: ['code-clone'],
    docs: ['settings'],
    status: 'ready',
    note: 'source 原为 code_clone，已统一为 code-clone。rule_id 仍是 CODE_CLONE_xxx（compliance_baselines 的 related_rules 引用了 CODE_CLONE），只在缺 source 时才会被兜底切坏。',
  },
  {
    key: 'firmware',
    name: '固件 / 二进制成分',
    kind: 'detector',
    backendEngine: null,
    emits: [],
    // 这些是**组件来源**（成分识别），不是 finding 来源，所以结果侧不单独分块
    componentSources: ['jar_maven', 'jar_manifest', 'elf_fingerprint', 'trivy_fs'],
    panels: [],
    expectsPanel: false,
    docs: ['settings'],
    docsVia: 'builtin-rules',
    status: 'ready',
  },
  {
    key: 'iast',
    name: 'IAST 运行时',
    kind: 'detector',
    backendEngine: null,
    emits: ['iast'],
    panels: ['iast'],
    docs: [],
    status: 'ready',
    note: 'iast_engine 的 source 原为 iast-builtin，已统一为 iast。',
  },
  {
    key: 'fuzzing',
    name: '模糊测试',
    kind: 'detector',
    backendEngine: null,
    emits: ['fuzzing'],
    panels: ['fuzzing'],
    docs: [],
    status: 'ready',
    note: 'fuzzing_engine 的 source 原为 fuzzing-builtin，已统一为 fuzzing。',
  },
  {
    key: 'dast',
    name: 'DAST 动态扫描',
    navLabel: 'DAST',
    nav: '/tools/dast',
    kind: 'detector',
    backendEngine: null,
    emits: ['dast', 'nuclei', 'zap'],
    panels: ['dast', 'nuclei', 'zap'],
    docs: ['settings'],
    status: 'ready',
    note: 'dast_engine 按工具写 nuclei / zap，已为两者补分块；rule_id 走 DAST_UNKNOWN 时落在 dast 分块。',
  },
  {
    key: 'zizmor',
    name: 'CI/CD 工作流检测（zizmor）',
    navLabel: 'zizmor',
    nav: '/tools/zizmor',
    kind: 'detector',
    backendEngine: null,
    emits: [],
    panels: ['cicd'],
    docs: ['settings'],
    status: 'ready',
    note: '由 CLI 产出，结果按 CI/CD 归块（result_merger 的 CICD_UNKNOWN → 兜底为 cicd）。',
  },
  {
    key: 'container',
    name: '容器配置检查',
    kind: 'detector',
    backendEngine: null,
    emits: ['container'],
    panels: ['container'],
    docs: [],
    status: 'ready',
    note: '来源由 rule_id 前缀产出（core/rules/container_config.py 的 CONTAINER-CONFIG-001），与分块一致。',
  },
  {
    key: 'cicd',
    name: 'CI/CD 检查',
    kind: 'detector',
    backendEngine: null,
    emits: ['cicd'],
    panels: ['cicd'],
    docs: [],
    status: 'ready',
  },
  {
    key: 'lifecycle',
    name: '组件生命周期 EOL',
    kind: 'detector',
    backendEngine: null,
    emits: ['lifecycle'],
    panels: ['lifecycle'],
    docs: [],
    status: 'ready',
    note: '来源由 rule_id 前缀产出（component_lifecycle.py 的 LIFECYCLE-001）。',
  },
  {
    key: 'activity',
    name: '维护活跃度',
    kind: 'detector',
    backendEngine: null,
    emits: ['activity'],
    panels: ['activity'],
    docs: [],
    status: 'ready',
    note: '来源由 rule_id 前缀产出（activity_score.py 的 ACTIVITY_SCORE_001）。',
  },
  {
    key: 'builtin-rules',
    name: '内置规则引擎（敏感信息 / 加密合规 / 固件指纹）',
    navLabel: '内置规则',
    nav: '/tools/builtin-rules',
    kind: 'detector',
    backendEngine: null,
    emits: [],
    panels: [],
    expectsPanel: false,
    docs: ['settings'],
    status: 'ready',
    note: '规则硬编码在引擎模块内，随平台版本发布；覆盖密钥、容器配置、CI-CD、EOL、活跃度等多个分块（这些分块由上面各自的条目认领）。',
  },
  {
    key: 'pipeline-rules',
    name: 'Pipeline 规则（国内漏洞库 / 来源风险 / 版本策略 / 许可证 / 恶意包库）',
    kind: 'detector',
    backendEngine: null,
    // 这些是规则库“来源”（rule_id 前缀 / 规则库字段），不是 finding 的 source 串：
    // 核对过库里真实数据，这些 source 从未出现（真实分布见 scripts/qa/inventory-issues.mjs）。
    // 因此不再写进 emits（避免“声明了却从不出现”的对不上，也避免总览页把它当成待办）。
    // 若产品确定要把它们做成结果分块，需同时：① 在 RESULT_PANELS 补分块；② 让规则写 finding 时带上这些 source。
    ruleSources: ['cn', 'source', 'version', 'license', 'malicious', 'PyPI', 'npm', 'Maven'],
    panels: [],
    expectsPanel: false,
    docs: [],
    status: 'ready',
    note: '这些来源由 rule_id 前缀或规则库字段产生（CN_VULN_001→cn、SOURCE_RISK_001→source、VERSION_POLICY_001→version、LICENSE_*→license、MALICIOUS_001→malicious；恶意包库条目的 source 是 PyPI/npm/Maven）。面板清单目前只覆盖引擎与部分检测器，规则来源未覆盖——是否要给它们分块属产品决定。',
  },
  {
    key: 'dtrack',
    name: 'OWASP Dependency-Track',
    kind: 'platform',
    backendEngine: null,
    emits: [],
    panels: [],
    expectsPanel: false,
    docs: ['settings'],
    navLabel: 'SBOM 管理',
    nav: '/tools/dtrack',
    status: 'deployed',
    note: 'SBOM 漏洞管理平台（独立容器），不参与本项目扫描编排，因此没有结果分块。',
  },
  {
    key: 'renovate',
    name: 'Renovate Bot 自动修复',
    kind: 'platform',
    backendEngine: null,
    emits: [],
    panels: [],
    expectsPanel: false,
    docs: ['settings'],
    navLabel: '自动修复',
    nav: '/tools/renovate',
    status: 'pending',
    note: '依赖更新机器人（自托管容器），补齐 GITHUB_TOKEN 后运行；不属于扫描引擎。',
  },
]

const panelSources = new Set(RESULT_PANELS.map((panel) => panel.source))
const claimedPanels = new Set(TOOL_INVENTORY.flatMap((item) => item.panels || []))
const expectsPanel = (item) => item.expectsPanel !== false

/**
 * 清单一致性问题：把"四处对不上"的地方算出来，交给总览页显示。
 *
 * 这不是报错清单，而是**待办清单**：每条都能落到具体哪一处要改。
 *
 * @returns `{level, title, detail}[]`
 *   level = 'warn'（显示会不一致）| 'info'（待补入口 / 已声明不覆盖）
 */
export function inventoryIssues(items = TOOL_INVENTORY) {
  const issues = []

  // ① 产出的来源串没有对应分块 → 结果页会长出"裸块"（标签就是原始 key）
  for (const item of items) {
    if (!expectsPanel(item)) continue
    const strays = (item.emits || []).filter((emit) => !panelSources.has(emit))
    if (strays.length) {
      issues.push({
        level: 'warn',
        title: `${item.name} 的产出串没有对应分块`,
        detail: `产出 ${strays.join(' / ')}，分块清单里没有这些 key，结果页会把它们显示成同名裸块（对应面板显示 0 条）。`,
      })
    }
  }

  // ② 后端引擎没有结果分块 → 有了检出也看不见分块
  for (const engine of BACKEND_ENGINES) {
    const item = items.find((entry) => entry.backendEngine === engine)
    if (item && expectsPanel(item) && !(item.panels || []).length) {
      issues.push({
        level: 'warn',
        title: `后端引擎 ${engine} 没有结果分块`,
        detail: `${item.name} 在 supported_engines 里，但结果侧没有专门分块；有检出时会以裸块形式出现。`,
      })
    }
  }

  // ③ 分块清单里没人认领的 → 要么没人产出，要么产出方用了另一个串（见 ①）
  for (const panel of RESULT_PANELS) {
    if (!claimedPanels.has(panel.source)) {
      issues.push({
        level: 'warn',
        title: `分块「${panel.label}」(${panel.source}) 没有对应工具`,
        detail: '分块清单里声明了它，但没有工具认领——需要确认产出方是谁，或把这一项从分块清单里去掉。',
      })
    }
  }

  // ④ 有独立正文却还没有导航入口 → 下一批要补的
  for (const item of items) {
    if (item.docsVia) continue // 正文并入别的条目（如 secret/firmware 并入内置规则引擎），不单开入口
    if ((item.docs || []).length && !item.nav) {
      issues.push({
        level: 'info',
        title: `${item.name} 有独立正文但还没有导航入口`,
        detail: '正文已在系统设置的工具条目里，可以照供应链安全工具的方式拆成独立入口。',
      })
    }
  }

  // ⑤ 已声明"不覆盖分块"但确实有产出来源 → 显式记一笔，避免以后被当成漏项
  for (const item of items) {
    if (expectsPanel(item)) continue
    if ((item.emits || []).length) {
      issues.push({
        level: 'info',
        title: `${item.name} 的来源不进结果分块（已声明）`,
        detail: `产出 ${item.emits.join(' / ')}。${item.note || ''}`,
      })
    }
  }

  return issues
}