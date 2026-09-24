/**
 * QAXD 图表基线（奇安信设计系统）
 *
 * 为什么要有这个文件：改造前 16 个图表里混着**三套色**——Ant Design（#1677FF/#52C41A/#F5222D）、
 * Tailwind（#22c55e/#dc2626）以及各页面自己写的 itemStyle，同一页面里“危险”同时有 #F5222D、
 * #dc2626、#CF1322 三种红。图表因此看起来不像一套产品。这里把**唯一事实源**收敛到 QAXD token。
 *
 * 来源与边界（重要，别把推断当规范）：
 * - Colors 段全部取自 QAXD 设计系统 frontmatter（accent/success/warning/danger/info、
 *   border/background、text_*、menu_* 暗色表面），**原样照抄，未改写数值**。
 * - QAXD 的 DESIGN.md **没有图表（dataviz）专章**，因此轴/网格/图例/提示框/多序列配色的具体数值
 *   属于**派生规则**（下面每条都写明派生依据），不是官方图表规范。拿到官方图表规范后应按其校准。
 */

/** QAXD 官方 token（原样引用，勿改数值） */
export const QAXD = {
  accent: '#2D6BE6',
  accentHover: '#3377FF',
  accentActive: '#285FCC',
  success: '#339900',
  successHover: '#3BB300',
  warning: '#FF8000',
  warningHover: '#FF9933',
  danger: '#FF3333',
  dangerHover: '#FF4D4D',
  dangerActive: '#E62D2D',
  info: '#2D6BE6',
  border: '#CCCCCC',
  borderDisabled: '#E6E6E6',
  background: '#FFFFFF',
  backgroundDisabled: '#F2F2F2',
  textPrimary: '#333333',
  textSecondary: '#333333',
  textTertiary: '#999999',
  textQuaternary: '#CCCCCC',
  // 暗色表面（QAXD 菜单暗色主题：祖先层 / 子层）——感知大屏场景的底
  surfaceDark: '#1D2939',
  surfaceDarker: '#131E2C',
}

/**
 * 严重程度 → QAXD 语义色。
 * 派生规则：critical=danger、high=warning、medium=warning 提亮、low=success、info=accent；
 * 每个级别同时给出 chip 用的浅底（同色相极低透明度），避免各页面各写一套 rgba。
 */
export const SEVERITY_COLORS = {
  critical: { text: QAXD.danger, bg: 'rgba(255, 51, 51, 0.10)' },
  high: { text: QAXD.warning, bg: 'rgba(255, 128, 0, 0.10)' },
  medium: { text: '#E07B00', bg: 'rgba(255, 153, 51, 0.12)' },
  low: { text: QAXD.success, bg: 'rgba(51, 153, 0, 0.10)' },
  info: { text: QAXD.accent, bg: 'rgba(45, 107, 230, 0.10)' },
  unknown: { text: QAXD.textTertiary, bg: QAXD.backgroundDisabled },
}

/** 风险状态 → QAXD 语义色（与严重程度同一套语义，避免状态用一套、严重用另一套） */
export const RISK_STATUS_COLORS = {
  OPEN: { text: QAXD.danger, bg: 'rgba(255, 51, 51, 0.10)' },
  CONFIRMED: { text: QAXD.warning, bg: 'rgba(255, 128, 0, 0.10)' },
  FALSE_POSITIVE: { text: QAXD.textTertiary, bg: QAXD.backgroundDisabled },
  FIXED: { text: QAXD.success, bg: 'rgba(51, 153, 0, 0.10)' },
  WONT_FIX: { text: QAXD.textTertiary, bg: QAXD.backgroundDisabled },
  RETESTING: { text: QAXD.accent, bg: 'rgba(45, 107, 230, 0.10)' },
}

/**
 * 多序列（非语义）配色：引擎分布、许可证分布、组件 Top 这类“只是分类”的数据。
 *
 * 派生规则：QAXD 只有 4 个语义色，分类图需要更多且可区分的色相，因此按
 * 「语义色优先 + 同色相降饱和/提亮派生」给出 8 色；派生色仅用于**非语义分类**，
 * 语义数据（严重程度/状态）必须走 SEVERITY_COLORS / RISK_STATUS_COLORS。
 */
export const SERIES_COLORS = [
  QAXD.accent,      // #2D6BE6 主色
  QAXD.success,     // #339900
  QAXD.warning,     // #FF8000
  QAXD.danger,      // #FF3333
  '#6E9BF0',        // accent 提亮派生
  '#66C23D',        // success 提亮派生
  '#FFB366',        // warning 提亮派生
  '#999999',        // text_tertiary，用于“其它/未识别”
]

/** 取第 i 个分类色（循环，保证同页多处配色一致） */
export const seriesColor = (index) => SERIES_COLORS[index % SERIES_COLORS.length]

/** 严重程度取色（大小写与中文标签都能用） */
export function severityColor(severity) {
  const key = String(severity || '').toLowerCase()
  const alias = { 严重: 'critical', 高危: 'high', 中危: 'medium', 低危: 'low', high: 'high', medium: 'medium', low: 'low', critical: 'critical' }
  return SEVERITY_COLORS[alias[key] || key] || SEVERITY_COLORS.unknown
}

/**
 * 共享图表默认项：轴、网格、图例、提示框、字号。
 *
 * 派生依据（QAXD 无图表专章，故按 token 语义落）：
 * - 文字：正文 #333（text_primary）、次要 #999（text_tertiary）；
 * - 边界：轴线 #CCC（border）、分隔线 #E6E6E6（border_disabled，比轴线更浅，避免网格抢戏）；
 * - 提示框：白底 + #CCC 边框 + #333 文字（与 QAXD 表面/边界 token 一致，不用高饱和底色）；
 * - 图例统一右上角、小方块 10×10，避免各图各写一套位置与符号。
 */
export function baseOption(overrides = {}) {
  const axisCommon = {
    axisLine: { lineStyle: { color: QAXD.border } },
    axisTick: { show: false },
    axisLabel: { color: QAXD.textTertiary, fontSize: 12 },
    splitLine: { lineStyle: { color: QAXD.borderDisabled, type: 'solid' } },
  }
  return {
    color: SERIES_COLORS,
    textStyle: { color: QAXD.textPrimary, fontSize: 12 },
    grid: { left: 8, right: 16, top: 32, bottom: 8, containLabel: true },
    legend: {
      top: 0,
      right: 0,
      icon: 'rect',
      itemWidth: 10,
      itemHeight: 10,
      itemGap: 12,
      textStyle: { color: QAXD.textTertiary, fontSize: 12 },
    },
    tooltip: {
      backgroundColor: QAXD.background,
      borderColor: QAXD.border,
      borderWidth: 1,
      textStyle: { color: QAXD.textPrimary, fontSize: 12 },
      extraCssText: 'box-shadow: 0 2px 8px rgba(0,0,0,0.12); border-radius: 4px;',
    },
    xAxis: axisCommon,
    yAxis: axisCommon,
    ...overrides,
  }
}

/**
 * ECharts 主题对象：注册为 `qaxd` 后，所有未显式指定颜色的图表自动落到 QAXD 色板。
 * 用法：registerQaxdTheme(echarts) 后给图表传 theme="qaxd"（见 QaxdChart 组件）。
 */
export const qaxdTheme = {
  color: SERIES_COLORS,
  textStyle: { color: QAXD.textPrimary, fontSize: 12 },
  legend: {
    icon: 'rect',
    itemWidth: 10,
    itemHeight: 10,
    textStyle: { color: QAXD.textTertiary, fontSize: 12 },
  },
  tooltip: {
    backgroundColor: QAXD.background,
    borderColor: QAXD.border,
    textStyle: { color: QAXD.textPrimary, fontSize: 12 },
  },
  categoryAxis: {
    axisLine: { lineStyle: { color: QAXD.border } },
    axisTick: { show: false },
    axisLabel: { color: QAXD.textTertiary },
    splitLine: { show: false },
  },
  valueAxis: {
    axisLine: { show: false },
    axisTick: { show: false },
    axisLabel: { color: QAXD.textTertiary },
    splitLine: { lineStyle: { color: QAXD.borderDisabled } },
  },
}

let registered = false

/** 注册一次即可（幂等）；返回主题名，便于调用处直接写 theme={QAXD_THEME_NAME} */
export function registerQaxdTheme(echarts) {
  if (!registered && echarts?.registerTheme) {
    echarts.registerTheme('qaxd', qaxdTheme)
    registered = true
  }
  return 'qaxd'
}

export const QAXD_THEME_NAME = 'qaxd'
