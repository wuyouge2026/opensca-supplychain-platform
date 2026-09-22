/**
 * 供应链安全工具的「身份清单」：导航（Layout）与工具页（SupplyChainTools）共用。
 *
 * 为什么单独一份：这 5 项能力既要在左侧导航各占一个入口，又要在工具页渲染成卡片。
 * 两处各写一份 key，迟早写歪——写歪的表现是"点了导航却打不开对应工具"，而且不会报错。
 * 这里只放身份（key + 导航短标签），卡片正文（描述/要点/按钮）仍留在页面里。
 */
export const SUPPLY_TOOLS = [
  { key: 'depreach', navLabel: '可达性分析' },
  { key: 'guarddog', navLabel: '恶意包检测' },
  { key: 'dtrack', navLabel: 'SBOM 管理' },
  { key: 'renovate', navLabel: '自动修复' },
  { key: 'slsa', navLabel: '构建溯源' },
]

/** 工具总览页（5 张卡片）。 */
export const SUPPLY_TOOLS_OVERVIEW = '/supply-tools'

/** 单个工具的路径；导航、卡片切换、面包屑都走这里拼，避免散落各处的字符串拼接。 */
export const supplyToolPath = (key) => `/supply-tools/${key}`
