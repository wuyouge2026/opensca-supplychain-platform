// ============================================================
// OpenSCA Design Token System
// 基于 Figma 高保真设计规范（v1.0）
// ============================================================

// ---- 1. 品牌色板 ----
export const Brand = {
  primary: "#1677FF",
  primaryHover: "#4096FF",
  primaryActive: "#0958D9",
  primaryBg: "#E6F7FF",
  success: "#52C41A",
  successHover: "#73D13D",
  warning: "#FA8C16",
  warningHover: "#FFA940",
  danger: "#F5222D",
  dangerHover: "#FF4D4F",
  info: "#13C2C2",
} as const;

// ---- 2. 风险等级色板 ----
export const Risk = {
  critical: { text: "#A8071A", bg: "#FFF1F0", border: "#FFA39E" },
  high: { text: "#CF1322", bg: "#FFF2F0", border: "#FFBB96" },
  medium: { text: "#FA8C16", bg: "#FFF7E6", border: "#FFD591" },
  low: { text: "#52C41A", bg: "#F6FFED", border: "#B7EB8F" },
  info: { text: "#1677FF", bg: "#E6F7FF", border: "#91D5FF" },
  none: { text: "#8C8C8C", bg: "#F5F5F5", border: "#D9D9D9" },
} as const;

// ---- 3. 状态色板 ----
export const Status = {
  pending: { text: "#8C8C8C", bg: "#F5F5F5", label: "待处理" },
  open: { text: "#CF1322", bg: "#FFF2F0", label: "待确认" },
  confirmed: { text: "#1677FF", bg: "#E6F7FF", label: "已确认" },
  inReview: { text: "#1677FF", bg: "#E6F7FF", label: "复核中" },
  remediating: { text: "#FA8C16", bg: "#FFF7E6", label: "整改中" },
  retested: { text: "#52C41A", bg: "#F6FFED", label: "已复测" },
  resolved: { text: "#52C41A", bg: "#F6FFED", label: "已解决" },
  closed: { text: "#237804", bg: "#F6FFED", label: "已关闭" },
  falsePositive: { text: "#8C8C8C", bg: "#F5F5F5", label: "误报" },
  accepted: { text: "#FA8C16", bg: "#FFF7E6", label: "已接受" },
  failed: { text: "#F5222D", bg: "#FFF2F0", label: "失败" },
  running: { text: "#1677FF", bg: "#E6F7FF", label: "进行中" },
  completed: { text: "#52C41A", bg: "#F6FFED", label: "已完成" },
} as const;

// ---- 4. 中性色板 ----
export const Neutral = {
  1: "#FFFFFF",
  2: "#FAFAFA",
  3: "#F5F5F5",
  4: "#F0F0F0",
  5: "#D9D9D9",
  6: "#BFBFBF",
  7: "#8C8C8C",
  8: "#595959",
  9: "#434343",
  10: "#262626",
  11: "#1F1F1F",
  12: "#141414",
} as const;

// ---- 5. 排版梯级 ----
export const TypeScale = {
  h1: { size: 32, weight: 700, lineHeight: 1.4 },
  h2: { size: 28, weight: 600, lineHeight: 1.4 },
  h3: { size: 24, weight: 600, lineHeight: 1.4 },
  title: { size: 20, weight: 600, lineHeight: 1.4 },
  subtitle: { size: 16, weight: 500, lineHeight: 1.5 },
  body: { size: 14, weight: 400, lineHeight: 1.6 },
  bodyBold: { size: 14, weight: 500, lineHeight: 1.5 },
  caption: { size: 12, weight: 400, lineHeight: 1.4 },
  small: { size: 10, weight: 500, lineHeight: 1.4 },
} as const;

// ---- 6. 间距梯级 ----
export const Spacing = {
  xxs: 2,
  xs: 4,
  sm: 8,
  md: 12,
  lg: 16,
  xl: 24,
  xxl: 32,
  xxxl: 48,
} as const;

// ---- 7. 阴影层级 ----
export const Shadow = {
  none: "none",
  sm: "0 1px 2px rgba(0,0,0,0.06), 0 1px 3px rgba(0,0,0,0.04)",
  md: "0 2px 4px rgba(0,0,0,0.06), 0 4px 6px rgba(0,0,0,0.05)",
  lg: "0 4px 8px rgba(0,0,0,0.08), 0 8px 16px rgba(0,0,0,0.06)",
  xl: "0 8px 16px rgba(0,0,0,0.10), 0 16px 32px rgba(0,0,0,0.08)",
} as const;

// ---- 8. 圆角 ----
export const Radius = {
  sm: 4,
  md: 8,
  lg: 12,
  xl: 16,
  round: 9999,
} as const;

// ---- 9. 动画曲线 ----
export const Easing = {
  easeOut: "cubic-bezier(0.16, 1, 0.3, 1)",
  easeInOut: "cubic-bezier(0.4, 0, 0.2, 1)",
  spring: "cubic-bezier(0.34, 1.56, 0.64, 1)",
} as const;

export const Duration = {
  fast: 150,
  normal: 200,
  slow: 300,
  xslow: 500,
} as const;

// ---- 10. 响应式断点 ----
export const Breakpoint = {
  xs: 480,
  sm: 576,
  md: 768,
  lg: 992,
  xl: 1200,
  xxl: 1440,
} as const;

// ---- 11. 布局 ----
export const Layout = {
  sidebarWidth: 240,
  headerHeight: 56,
  contentMaxWidth: 1440,
  gridGutter: 24,
  cardPadding: { x: 24, y: 20 },
} as const;

// ---- 12. Z-Index 层级 ----
export const ZIndex = {
  dropdown: 1000,
  sticky: 1020,
  modal: 1030,
  drawer: 1040,
  notification: 1050,
  tooltip: 1060,
} as const;

// ---- 13. 辅助函数 ----

export function getRiskColor(level: string) {
  return (Risk as any)[level] || Risk.none;
}

export function getStatusColor(status: string) {
  return (Status as any)[status] || Status.pending;
}
