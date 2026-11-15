/**
 * Copilot 场景化提示词库（建议提问）。
 *
 * 为什么独立成常量文件：提示词随产品功能与评估实战演进，抄在组件里每次都要
 * 重新 review 渲染逻辑；这里只管"问什么"，组件只管"怎么展示"。
 *
 * 两层分组：
 * - 资源组（resourceType）：finding / scan —— 详情页上下文，问题围绕具体资源；
 * - 页面组（pageGroup）：用户当前所在的功能页面 —— 问题围绕该页面的使用与解读。
 *   资源组优先（详情页问题更具体），否则按页面路径取页面组。
 *
 * 每条提示词都必须是"知识库里能答得上来的问题"——新提示词要配合知识库
 * （ai/copilot-knowledge.md）同步补充口径，否则模型会答"当前数据不足"。
 */

const RESOURCE_GROUPS = {
  finding: [
    '这个风险的影响是什么？',
    '应该怎么修复？',
    '是否需要立即处理？',
    '可达性是 UNREACHABLE 还需要修复吗？',
    '这个组件有没有官方修复版本？',
    '怎么标记为误报并发起复测？',
    '这条发现是哪个引擎报出来的？可信度如何？',
  ],
  scan: [
    '这次扫描的结果怎么看？',
    '各引擎的结果块分别代表什么含义？',
    '有哪些高风险项需要优先处理？',
    '扫描出来的漏洞和社区公开情报对不上，为什么？',
    '同一条发现被多个引擎报出来，这说明什么？',
    '结果里的 secret-builtin 块是查什么的？',
    '这次扫描的组件数量比预期少，可能是什么原因？',
    '怎么按引擎筛选这些发现？',
  ],
}

const PAGE_GROUPS = {
  default: [
    '这个平台能做什么？',
    '我要给一个 React 前端项目做供应链安全评估，该怎么开始？',
    '新建扫描时应该上传什么制品？源码包和二进制有什么区别？',
    '一次扫描会跑哪些引擎？各查什么问题？',
    '扫描一直卡住或失败了，该怎么排查？',
    'SBOM 是什么？给客户交付 SBOM 有什么用？',
    '项目的许可证风险怎么看？GPL 类组件会有什么影响？',
    '评估报告里都有什么内容？怎么导出给客户？',
  ],
  projects: [
    '项目中心里一个项目代表什么？和客户、供应商是什么关系？',
    '项目综合评分 0-100 是怎么算的？否决门是什么？',
    '怎么查看某个项目的历史扫描记录？',
    '项目状态（ACTIVE 等）有哪些取值？',
  ],
  risks: [
    '风险中心怎么按引擎 / 严重度 / 状态筛选发现？',
    '发现的状态有哪些？确认、误报、已修复分别怎么推进？',
    'REACHABLE 和 UNREACHABLE 的发现应该怎么区别处理？',
    'KEV 在册漏洞和普通漏洞的处理优先级有什么不同？',
    'EPSS 分数高的发现意味着什么？',
    '多引擎命中的发现为什么可信度更高？',
    '同一项目里 154 条发现，我应该先复核哪些？',
  ],
  sbom: [
    'SBOM 中心支持导出哪些格式？',
    'CycloneDX 格式的 SBOM 都包含哪些信息？',
    'SBOM 怎么对接 Dependency-Track 做持续监控？',
    'SBOM 和资产中心的关系是什么？',
    '给客户交付 SBOM 时应该注意什么？',
  ],
  compliance: [
    '合规中心的等保控制项是怎么和平台证据对照的？',
    '等保 2.0 检查表评估的整体流程是什么？',
    '合规结论的否决门是什么意思？',
    '等保 2.0 的六大控制类分别检查什么？',
  ],
  checklist: [
    '检查表评估的机器判定和人工判定冲突了怎么办？',
    '105 条条款的覆盖率怎么提升？',
    '材料缺口是指什么？怎么补充？',
    '检查表评估报告和风险评估报告有什么区别？',
    '检查表模板版本升级会影响进行中的评估作业吗？',
  ],
  reports: [
    '评估报告的 8 页模板里都有什么内容？',
    '报告里的执行摘要是谁写的？可以换吗？',
    '报告导出后怎么核对数据？',
    '证据包导出后包含哪些材料？审计时怎么用？',
  ],
  suppliers: [
    '供应商中心记录哪些信息？',
    '供应商的组件来源风险（域名信誉）怎么看？',
    '供应商和项目、客户之间的关联关系是什么？',
  ],
  binary: [
    '二进制制品中心能识别哪些格式？',
    '固件指纹识别的原理是什么？',
    '没有源码只有二进制制品，怎么做供应链评估？',
    'binary-fingerprints 特征库是怎么维护的？',
  ],
  tools: [
    '平台内置了哪些扫描引擎？各查什么？',
    '各引擎的规则库 / 特征库怎么更新？在哪里触发？',
    '内置规则引擎（敏感信息 / 加密合规 / 固件指纹）查什么？',
    '哪个引擎提供可达性分析？哪些引擎没有可达性结论？',
    '恶意包检测（guarddog + ai_malicious）的原理和误报率怎么样？',
  ],
  enterprise: [
    '企业仪表盘的统计口径是什么？和普通仪表盘有什么区别？',
    '多客户的评估数据是怎么隔离的？',
    '企业视角下怎么对比不同客户的整体风险？',
  ],
  audit: [
    '审计中心记录哪些操作？',
    '审计日志保留多久？在哪里配置？',
    '怎么用审计记录追溯一次风险处置的完整链路？',
  ],
  reviews: [
    '复核与复测的流程是什么？',
    '复测通过的标准是什么？',
    '复核记录会进报告和证据包吗？',
  ],
  topology: [
    '供应链拓扑图展示什么关系？',
    '拓扑图里的组件依赖链怎么看？',
    '拓扑能帮我发现什么类型的供应链风险？',
  ],
  evidence: [
    '证据包里有什么材料？',
    '审计或监管检查时证据包怎么用？',
    '证据包和报告的区别是什么？',
  ],
  admin: [
    'AI 大模型配置里 Endpoint、API Key、模型分别怎么填？',
    '修复建议草稿的生成、编辑、采纳流程是什么？',
    '许可证策略在哪里维护？',
    '系统设置里的 Token 有效期和审计日志开关是什么？',
    '规则库中心的更新频率和手动触发入口在哪里？',
  ],
}

/** 每次展示的建议条数（池内轮换，避免固定几条看腻）。 */
export const PROMPT_BATCH_SIZE = 8

/**
 * 按页面路径解析提示词分组（详情页路径由 resolveContext 的资源组优先处理）。
 */
export function groupForPath(pathname) {
  const path = (pathname || '/').split('?')[0]
  if (path === '/' || path.startsWith('/projects')) return 'default'
  if (path.startsWith('/risks') || path.startsWith('/findings')) return 'risks'
  if (path.startsWith('/sbom')) return 'sbom'
  if (path.startsWith('/compliance')) return 'compliance'
  if (path.startsWith('/checklist')) return 'checklist'
  if (path.startsWith('/reports')) return 'reports'
  if (path.startsWith('/suppliers')) return 'suppliers'
  if (path.startsWith('/binary')) return 'binary'
  if (path.startsWith('/tools')) return 'tools'
  if (path.startsWith('/enterprise')) return 'enterprise'
  if (path.startsWith('/audit')) return 'audit'
  if (path.startsWith('/reviews')) return 'reviews'
  if (path.startsWith('/topology')) return 'topology'
  if (path.startsWith('/evidence')) return 'evidence'
  if (path.startsWith('/ai-config') || path.startsWith('/remediation-drafts')
    || path.startsWith('/license-policy') || path.startsWith('/settings')) return 'admin'
  return 'default'
}

/**
 * 从分组池中按偏移取一批提示词（循环轮换）。
 *
 * @param {string} group 分组 key（资源组 / 页面组）
 * @param {number} offset 轮换偏移（"换一批"按钮 +1）
 * @returns {string[]} 建议提问列表
 */
export function pickPrompts(group, offset = 0) {
  const pool = RESOURCE_GROUPS[group] || PAGE_GROUPS[group] || PAGE_GROUPS.default
  const size = Math.min(PROMPT_BATCH_SIZE, pool.length)
  const start = ((offset % pool.length) + pool.length) % pool.length
  const out = []
  for (let i = 0; i < size; i += 1) {
    out.push(pool[(start + i) % pool.length])
  }
  return out
}
