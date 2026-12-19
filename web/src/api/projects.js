import request from '../sdk/request'

/**
 * 项目状态六态流转 API（2026-12-18 P1）。
 *
 * 与 api/stages.js 同一口径：把服务端中文可读消息提到 err.message 并保留 status 与
 * response（页面据此区分 409（非法跃迁/跨租户 404）与普通网络错误）。
 */
async function projectRequest(config) {
  try {
    const res = await request(config)
    return res.data
  } catch (err) {
    const message =
      err.response?.data?.message ||
      err.response?.data?.error ||
      err.message ||
      '项目状态操作失败'
    const error = new Error(message)
    error.status = err.response?.status
    error.response = err.response
    throw error
  }
}

/**
 * POST /projects/:projectId/status — 项目状态六态流转（需 project:edit）。
 *
 * 流转矩阵（非法跃迁 409，响应 body 的 message 列出允许目标）：
 *   DRAFT→ACTIVE；ACTIVE→PENDING_FIX→ACTIVE；ACTIVE→PENDING_VERIFY→CLOSED_LOOP；
 *   CLOSED_LOOP→ARCHIVED→ACTIVE；PENDING_FIX→PENDING_VERIFY。
 *
 * @param {string|number} projectId 项目 ID
 * @param {{status: string, reason?: string}} body 目标状态与可选原因（审计留痕）
 * @returns {Promise<{projectId, from, to, reason}>} 推进结果
 */
export async function changeProjectStatus(projectId, body) {
  return projectRequest({
    method: 'post',
    url: `/projects/${encodeURIComponent(projectId)}/status`,
    data: body,
  })
}

/** 项目状态六态的中文标签（ProjectCenter 列与 ProjectDetail chip 共用，不重复维护）。 */
export const PROJECT_STATUS_LABELS = {
  DRAFT: '草稿',
  ACTIVE: '进行中',
  PENDING_FIX: '待整改',
  PENDING_VERIFY: '待验证',
  CLOSED_LOOP: '已闭环',
  ARCHIVED: '已归档',
}

/**
 * 每个状态允许的目标状态（与后端 ProjectService.PROJECT_TRANSITIONS 矩阵一致，前端只用于
 * 控制「状态推进」按钮可见性——合法性以后端 409 为准，这里只隐藏必然失败的选项）。
 */
export const PROJECT_STATUS_TRANSITIONS = {
  DRAFT: ['ACTIVE'],
  ACTIVE: ['PENDING_FIX', 'PENDING_VERIFY'],
  PENDING_FIX: ['ACTIVE', 'PENDING_VERIFY'],
  PENDING_VERIFY: ['CLOSED_LOOP'],
  CLOSED_LOOP: ['ARCHIVED'],
  ARCHIVED: ['ACTIVE'],
}

/**
 * MUI Chip 颜色：草稿/归档中性，进行中主色，整改/待验证警示，已闭环成功。
 */
export const PROJECT_STATUS_COLORS = {
  DRAFT: 'default',
  ACTIVE: 'primary',
  PENDING_FIX: 'warning',
  PENDING_VERIFY: 'info',
  CLOSED_LOOP: 'success',
  ARCHIVED: 'default',
}
