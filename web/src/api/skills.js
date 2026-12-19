import request from '../sdk/request'

/**
 * Copilot 技能包 API（2026-12-19 技能管理页，独立模块不改 api/client.js）。
 *
 * 与 api/exceptions.js 同一口径：把服务端中文可读消息提到 err.message 并保留 status。
 * 列表/详情对所有登录用户开放；创建/更新/删除/上传是 ADMIN 专属（后端 AdminGuard）。
 * 技能包是文件目录（<skills-dir>/<name>/SKILL.md + scripts/refs 附件）。
 */
async function skillRequest(config) {
  try {
    const res = await request(config)
    return res.data
  } catch (err) {
    const message =
      err.response?.data?.message ||
      err.response?.data?.error ||
      err.message ||
      '技能操作失败'
    const error = new Error(message)
    error.status = err.response?.status
    error.response = err.response
    throw error
  }
}

/**
 * GET /ai/copilot/skills — 技能摘要列表。
 *
 * @returns {Promise<{items: Array<{name: string, description: string, valid: boolean,
 *   fileCount: number, scriptCount: number, updatedAt: string}>}>}
 */
export async function fetchCopilotSkills() {
  return skillRequest({ method: 'get', url: '/ai/copilot/skills' })
}

/**
 * GET /ai/copilot/skills/:name — 完整技能包（skillMd 全文 + 文件清单 + 分节）。
 *
 * @param {string} name 技能名（[a-z0-9-]+）
 * @returns {Promise<{name: string, description: string, skillMd: string, files: string[],
 *   scripts: string[], sections: Array<object>, updatedAt: string}>}
 */
export async function fetchCopilotSkill(name) {
  return skillRequest({ method: 'get', url: `/ai/copilot/skills/${encodeURIComponent(name)}` })
}

/**
 * POST /ai/copilot/skills — 创建技能（ADMIN；JSON：skillMd + 可选附件）。
 *
 * @param {{name: string, skillMd: string, files?: Array<{path: string, content: string}>}} body
 */
export async function createCopilotSkill(body) {
  return skillRequest({ method: 'post', url: '/ai/copilot/skills', data: body })
}

/**
 * PUT /ai/copilot/skills/:name — 更新技能（ADMIN；覆盖 SKILL.md 与附件）。
 *
 * @param {string} name 技能名
 * @param {{name: string, skillMd: string, files?: Array<{path: string, content: string}>}} body
 */
export async function updateCopilotSkill(name, body) {
  return skillRequest({
    method: 'put',
    url: `/ai/copilot/skills/${encodeURIComponent(name)}`,
    data: body,
  })
}

/**
 * DELETE /ai/copilot/skills/:name — 删除技能（ADMIN；目录整体移除）。
 *
 * @param {string} name 技能名
 */
export async function deleteCopilotSkill(name) {
  return skillRequest({ method: 'delete', url: `/ai/copilot/skills/${encodeURIComponent(name)}` })
}

/**
 * POST /ai/copilot/skills/multipart — 上传技能包（ADMIN）。
 *
 * @param {FormData} formData 含 SKILL.md（必填；技能名取自 front matter）与可选 files[]
 */
export async function uploadCopilotSkill(formData) {
  return skillRequest({
    method: 'post',
    url: '/ai/copilot/skills/multipart',
    data: formData,
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

/** 技能包模板（新建对话框预填：front matter 的 name 必须与技能名一致）。 */
export const SKILL_MD_TEMPLATE = `---
name: my-skill
description: 一句话说明这个技能解决什么问题、何时使用
---

# 技能标题

## 使用场景

说明什么时候应使用本技能。

## 步骤

1. 第一步
2. 第二步
`
