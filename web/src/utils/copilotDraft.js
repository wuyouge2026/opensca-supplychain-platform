/**
 * Copilot 输入框草稿持久化工具（2026-12-18）。
 *
 * 两个表面（独立页 /copilot 与右侧抽屉）各自独立的 sessionStorage 键，互不覆盖：
 * - `copilot.draft.page`   → pages/CopilotPage.jsx（页面随路由卸载，路由切换/刷新都要能找回）；
 * - `copilot.draft.drawer` → components/CopilotDrawer.jsx（组件常驻，但浏览器刷新仍会丢）。
 *
 * 选 **sessionStorage 而非 localStorage**：草稿是易逝的工作状态——关闭标签页后不应该
 * 在下次会话"复活"一段过期草稿；sessionStorage 的标签页隔离也避免多标签互相串扰。
 *
 * 存取都是防御式包裹：隐私模式 / 存储被禁用时静默退化为「不持久化」，不影响输入框本身。
 */

/** 独立页（pages/CopilotPage.jsx）草稿的 sessionStorage 键。 */
export const COPILOT_PAGE_DRAFT_KEY = 'copilot.draft.page'

/** 抽屉（components/CopilotDrawer.jsx）草稿的 sessionStorage 键。 */
export const COPILOT_DRAWER_DRAFT_KEY = 'copilot.draft.drawer'

/** 读草稿：无值 / 存储不可用 / 空串一律返回 ''（空串没有恢复价值）。 */
export function readCopilotDraft(storageKey) {
  if (typeof window === 'undefined' || !storageKey) return ''
  try {
    return window.sessionStorage.getItem(storageKey) || ''
  } catch {
    // 隐私模式 / 存储被禁用：读不到就按空草稿走，不影响输入框
    return ''
  }
}

/**
 * 写草稿：空串清除键（用户删光了字，下次回来不该"复活"）。
 * 写失败只影响"下次记住"，不影响本次输入。
 */
export function writeCopilotDraft(storageKey, value) {
  if (typeof window === 'undefined' || !storageKey) return
  try {
    if (value) {
      window.sessionStorage.setItem(storageKey, value)
    } else {
      window.sessionStorage.removeItem(storageKey)
    }
  } catch {
    // 写失败只影响"下次记住"，不影响本次输入
  }
}

/** 清除草稿键（发送成功 / 切换上下文时）。 */
export function clearCopilotDraft(storageKey) {
  if (typeof window === 'undefined' || !storageKey) return
  try {
    window.sessionStorage.removeItem(storageKey)
  } catch {
    // 清除失败只影响"下次残留"，不影响本次输入
  }
}
