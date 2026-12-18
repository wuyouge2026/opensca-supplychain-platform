/**
 * 历史会话按项目分组的纯函数（2026-12-18）。
 *
 * 背景：工作区绑定打通后，会话行带着 `resourceType='project'` + `resourceId`
 * 落库；历史列表要按「每个项目里的会话都展示在项目里」分组展示——项目组 +
 * 「未绑定」兜底组。分组在客户端做（后端列表接口已有 resourceType/resourceId
 * 过滤参数，一次拉取 + 客户端分组即可，无需新增分组端点）。
 */

/** 「未绑定」组的 key（resource_type='none' 等非 project 会话都归这里）。 */
export const UNGROUPED_PROJECT_KEY = '__ungrouped__'

/** 项目组的标题前缀。 */
const PROJECT_LABEL_PREFIX = '项目：'

/**
 * 会话时间 → 排序毫秒值；缺失/非法按最旧（0）处理，绝不抛错。
 */
function updatedTimeOf(conversation) {
  const time = Date.parse(String(conversation?.updatedAt || ''))
  return Number.isNaN(time) ? 0 : time
}

/**
 * 把会话列表按项目分组。
 *
 * @param {Array<object>} conversations 服务端会话行（{id, title, resourceType,
 *   resourceId, updatedAt, messageCount, ...}；已是工作区过滤后的顺序——updated 倒序）
 * @param {Array<{id: number|string, name?: string}>} projects 工作区清单（id→name 映射）
 * @param {number} [now] 当前时间（保留参数以备相对时间展示；分组只依赖相对顺序）
 * @returns {Array<{key: string, label: string, conversations: Array<object>}>}
 *   项目组在前（按组内最新会话的 updatedAt 倒序），「未绑定」组固定最后。
 *   组内会话保持入参顺序（服务端已按 updated 倒序）。
 */
export function groupConversationsByProject(conversations, projects, now = Date.now()) {
  void now
  const items = Array.isArray(conversations) ? conversations.filter(Boolean) : []
  if (!items.length) {
    return []
  }
  // id → 项目名（缺名/空名回退 `#id`，绝不渲染空标题）
  const nameById = new Map()
  ;(Array.isArray(projects) ? projects : []).forEach((project) => {
    if (project && project.id != null) {
      const id = String(project.id)
      const name = String(project.name || '').trim()
      nameById.set(id, name ? name : `#${id}`)
    }
  })

  // 稳定分组：key → {key, label, latest, conversations}（插入序即服务端顺序）
  const groups = new Map()
  items.forEach((conversation) => {
    const bound = conversation.resourceType === 'project' && conversation.resourceId != null
      && String(conversation.resourceId).trim() !== ''
    const key = bound ? String(conversation.resourceId).trim() : UNGROUPED_PROJECT_KEY
    let group = groups.get(key)
    if (!group) {
      const label = key === UNGROUPED_PROJECT_KEY
        ? '未绑定'
        : `${PROJECT_LABEL_PREFIX}${nameById.get(key) || `#${key}`}`
      group = { key, label, latest: 0, conversations: [] }
      groups.set(key, group)
    }
    const time = updatedTimeOf(conversation)
    if (time > group.latest) {
      group.latest = time
    }
    group.conversations.push(conversation)
  })

  // 项目组按组内最新会话倒序；「未绑定」固定最后（同 time 用 key 保稳定序）
  const ungrouped = groups.get(UNGROUPED_PROJECT_KEY)
  const projectGroups = [...groups.values()].filter((group) => group.key !== UNGROUPED_PROJECT_KEY)
  projectGroups.sort((a, b) => (b.latest - a.latest) || a.key.localeCompare(b.key))
  const ordered = ungrouped ? [...projectGroups, ungrouped] : projectGroups
  return ordered.map(({ key, label, conversations: grouped }) => ({ key, label, conversations: grouped }))
}
