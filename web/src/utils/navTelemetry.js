// ============================================================
// R5 导航点击埋点（轻量本地方案，P3 计划 R5）
//
// 记录导航页面项点击频次到 localStorage（每人本地、上限 200 项防膨胀），
// 仪表板展示「常用入口 Top 10」供用户自助快速回访；后续可平滑升级为
// 服务端聚合（替换 recordNavClick 的实现即可，页面消费方不变）。
// ============================================================

const STORAGE_KEY = 'opensca.nav.clicks'
const MAX_ENTRIES = 200

function readAll() {
  try {
    const raw = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}')
    return raw && typeof raw === 'object' ? raw : {}
  } catch {
    return {}
  }
}

function writeAll(data) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(data))
  } catch {
    // 存储不可用（隐私模式/配额）时静默降级——埋点不得影响导航
  }
}

/** 记录一次导航点击（页面项跳转）。任何异常不得影响导航。 */
export function recordNavClick(path, label = '') {
  if (!path) return
  try {
    const data = readAll()
    const entry = data[path] || { label: label || path, count: 0 }
    entry.count += 1
    entry.label = label || entry.label
    entry.lastAt = new Date().toISOString()
    data[path] = entry
    const keys = Object.keys(data)
    if (keys.length > MAX_ENTRIES) {
      keys
        .sort((a, b) => (data[a].lastAt || '').localeCompare(data[b].lastAt || ''))
        .slice(0, keys.length - MAX_ENTRIES)
        .forEach((k) => delete data[k])
    }
    writeAll(data)
  } catch {
    // 忽略：埋点是旁路能力
  }
}

/** 常用入口统计（按点击次数降序）。 */
export function getNavStats(topN = 10) {
  const data = readAll()
  return Object.entries(data)
    .map(([path, v]) => ({ path, label: v.label || path, count: v.count || 0, lastAt: v.lastAt || '' }))
    .sort((a, b) => b.count - a.count || b.lastAt.localeCompare(a.lastAt))
    .slice(0, topN)
}

/** 清空本机统计（系统设置/隐私场景）。 */
export function clearNavStats() {
  try {
    localStorage.removeItem(STORAGE_KEY)
  } catch {
    // 忽略
  }
}
