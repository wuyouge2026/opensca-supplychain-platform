/**
 * 引擎与工具的「唯一清单」——前端侧真相表。
 *
 * 背景：同一个工具在四处各有一份清单，数量与名字都不一致，后果是"导航里点进去没内容"
 * 或"后端有、界面看不见"。本文件把四处对齐成一张表，并让页面把**对不上的地方**显式列出来。
 *
 * 四处依据（改动时要同步这里）：
 *   1. 后端外部引擎：opensca_scanner/service/scanner_models.py:14 的 supported_engines
 *   2. 扫描结果分块：web/src/components/EnginePanels.jsx 的 ENGINE_SOURCES
 *   3. 结果来源串：各 core/engines/*_engine.py 的 "source" 与 core/aggregator/result_merger.py 的 rule_id
 *      （EnginePanels.findingSource 取 extra_data.source，取不到则取 rule_id 前缀）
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
  { source: 'semgrep', label: 'Semgrep（代码）' },
  { source: 'secret-builtin', label: '密钥/凭据泄露' },
  { source: 'depreach', label: '可达性分析 depeReach' },
  { source: 'jelly', label: 'Jelly 静态分析' },
  { source: 'provenance', label: '来源证明 SLSA/in-toto' },
  { source: 'code-clone', label: '代码克隆检测' },
  { source: 'container', label: '容器配置检查' },
  { source: 'cicd', label: 'CI/CD 检查' },
  { source: 'lifecycle', label: '组件生命周期 EOL' },
  { source: 'activity', label: '维护活跃度' },
  { source: 'iast', label: 'IAST 运行时' },
  { source: 'fuzzing', label: '模糊测试' },
  { source: 'dast', label: 'DAST 动态扫描' },
]

/**
 * 统一清单。
 *
 * kind：engine（参与扫描编排）/ detector（内置检测器，随扫描跑但不是外部引擎）
 *       / platform（平台级能力，不参与本项目扫描）
 * backendEngine：对应 BACKEND_ENGINES 的 key（null = 不在外部引擎编排里）
 * emits：实际产出的 finding 来源串（**已核对源码**；空数组=未定位到产出方）
 * panels：对应的结果分块 key（EnginePanels 的 source）
 * docs：独立正文出处（'settings'=系统设置的工具条目，'supply-tools'=供应链安全工具页卡片）
 * nav：导航入口（本期只有 5 项平台能力挂了）
 */
export const TOOL_INVENTORY = [
  {
    key: 'trivy',
    name: 'Trivy 漏洞扫描',
    kind: 'engine',
    backendEngine: 'trivy',
    emits: ['trivy'],
    panels: ['trivy'],
    docs: ['settings'],
    status: 'ready',
  },
  {
    key: 'semgrep',
    name: 'Semgrep 代码规则',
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
    docs: ['settings', 'supply-tools'],
    nav: '/supply-tools/depreach',
    status: 'ready',
  },
  {
    key: 'osvscanner',
    name: 'OSV 漏洞扫描',
    kind: 'engine',
    backendEngine: 'osvscanner',
    emits: ['osv-scanner'],
    panels: ['osv-scanner'],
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
    panels: [],
    docs: ['settings', 'supply-tools'],
    nav: '/supply-tools/guarddog',
    status: 'ready',
    note: '已注册为引擎且已有能力卡，但结果侧没有专门分块——扫描结果里会长出一个名为 guarddog 的裸块。',
  },
  {
    key: 'opensca',
    name: 'OpenSCA（核心 SCA）',
    kind: 'engine',
    backendEngine: 'opensca',
    emits: [],
    panels: [],
    docs: [],
    status: 'ready',
    note: '平台自带核心 SCA（opensca-cli），结果不单独标注来源，也未在设置里单列。',
  },
  {
    key: 'ai_malicious',
    name: 'AI 恶意包判定',
    kind: 'engine',
    backendEngine: 'ai_malicious',
    emits: [],
    panels: [],
    docs: [],
    status: 'ready',
    note: '产出恶意概率字段（ai_malicious.py），未定位到它写入 finding.source 的位置。',
  },
  {
    key: 'secret',
    name: '密钥/凭据泄露',
    kind: 'detector',
    backendEngine: null,
    emits: ['secret-builtin'],
    panels: ['secret-builtin'],
    docs: ['settings'],
    status: 'ready',
  },
  {
    key: 'provenance',
    name: 'SLSA 构建溯源',
    kind: 'platform',
    backendEngine: null,
    emits: ['provenance', 'provenance-builtin'],
    panels: ['provenance'],
    docs: ['settings', 'supply-tools'],
    nav: '/supply-tools/slsa',
    status: 'configured',
    note: 'result_merger 走 rule_id PROVENANCE_UNKNOWN（→ 命中分块），provenance_engine 直接写 provenance-builtin（→ 会长出裸块）。两条路并存。',
  },
  {
    key: 'codeclone',
    name: '代码克隆 / 许可证检测',
    kind: 'detector',
    backendEngine: null,
    emits: ['code_clone'],
    panels: ['code-clone'],
    docs: ['settings'],
    status: 'ready',
    note: '产出串是 code_clone（下划线），分块 key 是 code-clone（连字符），且 findingSource 会按下划线切成 code —— 两者对不上。',
  },
  {
    key: 'firmware',
    name: '固件 / 二进制成分',
    kind: 'detector',
    backendEngine: null,
    emits: ['jar_maven', 'jar_manifest', 'elf_fingerprint', 'trivy_fs'],
    panels: [],
    docs: ['settings'],
    status: 'ready',
    note: '产出的是组件来源（成分识别），不是 finding 来源，所以结果侧不单独分块。',
  },
  {
    key: 'iast',
    name: 'IAST 运行时',
    kind: 'detector',
    backendEngine: null,
    emits: ['iast', 'iast-builtin'],
    panels: ['iast'],
    docs: [],
    status: 'ready',
    note: 'result_merger 走 IAST_UNKNOWN（→ 命中分块），iast_engine 直接写 iast-builtin（→ 会长出裸块）。',
  },
  {
    key: 'fuzzing',
    name: '模糊测试',
    kind: 'detector',
    backendEngine: null,
    emits: ['fuzzing-builtin'],
    panels: ['fuzzing'],
    docs: [],
    status: 'ready',
    note: '产出串是 fuzzing-builtin，分块 key 是 fuzzing —— 对不上，面板会显示 0 条。',
  },
  {
    key: 'dast',
    name: 'DAST 动态扫描',
    kind: 'detector',
    backendEngine: null,
    emits: ['dast', 'nuclei', 'zap'],
    panels: ['dast'],
    docs: ['settings'],
    status: 'ready',
    note: 'dast_engine 按工具写 nuclei / zap（→ 会长出两个裸块）；result_merger 走 DAST_UNKNOWN 才命中分块。',
  },
  {
    key: 'zizmor',
    name: 'CI/CD 工作流检测（zizmor）',
    kind: 'detector',
    backendEngine: null,
    emits: [],
    panels: [],
    docs: ['settings'],
    status: 'ready',
    note: '由 CLI 产出，未定位到它写入 finding.source 的位置（结果可能并入 CI/CD 分块）。',
  },
  {
    key: 'codeclone-license',
    name: '内置规则引擎（敏感信息 / 加密合规 / 固件指纹）',
    kind: 'detector',
    backendEngine: null,
    emits: [],
    panels: [],
    docs: ['settings'],
    status: 'ready',
    note: '规则硬编码在引擎模块内，随平台版本发布；覆盖密钥、容器配置、CI-CD、EOL、活跃度等多个分块。',
  },
  {
    key: 'container',
    name: '容器配置检查',
    kind: 'detector',
    backendEngine: null,
    emits: [],
    panels: ['container'],
    docs: [],
    status: 'ready',
    note: '分块已声明，但未在 Python/Java 源码里定位到产出 container 来源的地方——待确认。',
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
  },
  {
    key: 'dtrack',
    name: 'OWASP Dependency-Track',
    kind: 'platform',
    backendEngine: null,
    emits: [],
    panels: [],
    docs: ['settings', 'supply-tools'],
    nav: '/supply-tools/dtrack',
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
    docs: ['settings', 'supply-tools'],
    nav: '/supply-tools/renovate',
    status: 'pending',
    note: '依赖更新机器人（自托管容器），补齐 GITHUB_TOKEN 后运行；不属于扫描引擎。',
  },
]

/** 结果分块中确被某个工具认领的 key 集合。 */
const claimedPanels = new Set(TOOL_INVENTORY.flatMap((item) => item.panels || []))
const panelSources = new Set(RESULT_PANELS.map((panel) => panel.source))

/**
 * 清单一致性问题：把"四处对不上"的地方算出来，交给总览页显示。
 *
 * 这不是报错清单，而是**待办清单**：每一条都能落到具体哪一处要改。
 *
 * @returns `{level, title, detail}[]`；level 为 'blocker'（结果会错位）| 'warn'（会多出裸块/面板显示 0）| 'info'（设计如此）
 */
export function inventoryIssues(items = TOOL_INVENTORY) {
  const issues = []

  // ① 产出的来源串没有对应分块 → 扫描结果里会长出"裸块"（标签就是原始 key）
  for (const item of items) {
    const strays = (item.emits || []).filter((emit) => !panelSources.has(emit))
    if (strays.length) {
      issues.push({
        level: 'warn',
        title: `${item.name} 的产出串没有对应分块`,
        detail: `产出 ${strays.join(' / ')}，分块清单里没有这些 key，结果页会把它们显示成同名裸块（面板对应项显示 0 条）。`,
      })
    }
  }

  // ② 后端引擎没有结果分块 → 有了检出也看不见分块
  for (const engine of BACKEND_ENGINES) {
    const item = items.find((entry) => entry.backendEngine === engine)
    if (item && !(item.panels || []).length) {
      issues.push({
        level: 'warn',
        title: `后端引擎 ${engine} 没有结果分块`,
        detail: `${item.name} 在 supported_engines 里，但结果侧没有专门分块；有检出时会以裸块形式出现。`,
      })
    }
  }

  // ③ 分块清单里没人认领的 → 要么是没人产出，要么是产出方用了另一个串（见 ①）
  for (const panel of RESULT_PANELS) {
    if (!claimedPanels.has(panel.source)) {
      issues.push({
        level: 'warn',
        title: `分块「${panel.label}」(${panel.source}) 没有对应工具`,
        detail: '分块清单里声明了它，但没有工具认领——需要确认产出方是谁，或把这一项从分块清单里去掉。',
      })
    }
  }

  // ④ 有独立正文却还没有导航入口 → 下一批要补的（本期只补了 5 项平台能力）
  for (const item of items) {
    if ((item.docs || []).length && !item.nav) {
      issues.push({
        level: 'info',
        title: `${item.name} 有独立正文但还没有导航入口`,
        detail: '正文已在系统设置的工具条目里，可以照供应链安全工具的方式拆成独立入口。',
      })
    }
  }

  return issues
}
