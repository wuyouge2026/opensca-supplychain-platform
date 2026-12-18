import { describe, it, expect } from 'vitest'
import { groupConversationsByProject, UNGROUPED_PROJECT_KEY } from '../utils/copilotHistory'

/**
 * 历史会话按项目分组（2026-12-18）的纯函数契约：
 *
 * - 每条会话按其 `resourceType === 'project'` 的 `resourceId` 归入对应项目分组；
 *   其他 resourceType（none/finding/scan）与缺失值一律归「未绑定」组；
 * - 组标题用项目名（id→name 映射取自工作区清单）；找不到名字回退 `项目 #id`；
 * - 「未绑定」组固定排最后；项目组之间按**组内最新会话**的 updatedAt 倒序
 *   （用户最关心的项目排最前）；组内会话保持服务端返回顺序（updated 倒序）；
 * - 无会话的项目不产生空组；
 * - 空输入 → 空数组。
 */

const NOW = Date.parse('2026-12-18T10:00:00Z')

/** 服务端会话行的最小形状（updatedAt 越大越新）。 */
function conv(id, resourceId, updatedAt, title, resourceType = 'project') {
  return {
    id,
    title: title || `会话${id}`,
    resourceType,
    resourceId,
    messageCount: 2,
    updatedAt,
  }
}

describe('copilotHistory · groupConversationsByProject', () => {
  it('把会话归入对应项目组并使用项目名作组标题', () => {
    const groups = groupConversationsByProject(
      [
        conv(1, '69', '2026-12-18T09:00:00Z'),
        conv(2, '69', '2026-12-18T08:00:00Z'),
        conv(3, '3', '2026-12-18T07:00:00Z'),
      ],
      [{ id: 69, name: '数据安全风险评估' }, { id: 3, name: '支付平台' }],
      NOW,
    )

    expect(groups).toHaveLength(2)
    expect(groups[0]).toMatchObject({ key: '69', label: '项目：数据安全风险评估' })
    expect(groups[0].conversations.map((c) => c.id)).toEqual([1, 2])
    expect(groups[1]).toMatchObject({ key: '3', label: '项目：支付平台' })
    expect(groups[1].conversations.map((c) => c.id)).toEqual([3])
  })

  it('none/finding/scan 与缺 resourceId 的会话都归「未绑定」组', () => {
    const groups = groupConversationsByProject(
      [
        conv(10, '', '2026-12-18T09:00:00Z', '无绑定', 'none'),
        conv(11, '5', '2026-12-18T08:30:00Z', '风险上下文', 'finding'),
        conv(12, '8', '2026-12-18T08:00:00Z', '扫描上下文', 'scan'),
        conv(13, '', '2026-12-18T07:30:00Z', '旧会话', 'none'),
      ],
      [{ id: 5, name: '某项目' }],
      NOW,
    )

    expect(groups).toHaveLength(1)
    const ungrouped = groups[0]
    expect(ungrouped.key).toBe(UNGROUPED_PROJECT_KEY)
    expect(ungrouped.label).toBe('未绑定')
    expect(ungrouped.conversations.map((c) => c.id)).toEqual([10, 11, 12, 13])
  })

  it('项目组按组内最新会话排序，未绑定组固定最后', () => {
    const groups = groupConversationsByProject(
      [
        conv(1, '69', '2026-12-16T09:00:00Z'), // 69 组最新 = 16 日
        conv(2, '3', '2026-12-17T08:00:00Z'), // 3 组最新 = 17 日 → 排前
        conv(3, 'none-none', '2026-12-18T09:59:00Z', '最近一条', 'none'), // 未绑定排最后
        conv(4, '77', '2026-12-15T09:00:00Z'), // 77 组最新 = 15 日 → 排最后的项目组
      ],
      [{ id: 69, name: '数据安全' }, { id: 3, name: '支付平台' }, { id: 77, name: '门户' }],
      NOW,
    )

    expect(groups.map((g) => g.key)).toEqual(['3', '69', '77', UNGROUPED_PROJECT_KEY])
    // 未绑定组内仍按服务端顺序（updated 倒序）
    expect(groups[3].conversations.map((c) => c.id)).toEqual([3])
  })

  it('项目 id 不在工作区清单时组标题回退「项目 #id」', () => {
    const groups = groupConversationsByProject(
      [conv(1, '123', '2026-12-18T09:00:00Z')],
      [],
      NOW,
    )

    expect(groups).toHaveLength(1)
    expect(groups[0].label).toBe('项目：#123')
    expect(groups[0].conversations).toHaveLength(1)
  })

  it('已删除的项目（清单里没有）也不会落到未绑定组', () => {
    const groups = groupConversationsByProject(
      [
        conv(1, '123', '2026-12-18T09:00:00Z'),
        conv(2, '', '2026-12-17T09:00:00Z', '无绑定', 'none'),
      ],
      [],
      NOW,
    )

    expect(groups.map((g) => g.key)).toEqual(['123', UNGROUPED_PROJECT_KEY])
  })

  it('清单里的项目名缺失时回退 id 拼接，空名不渲染成空标题', () => {
    const groups = groupConversationsByProject(
      [conv(1, '9', '2026-12-18T09:00:00Z')],
      [{ id: 9, name: '' }],
      NOW,
    )

    expect(groups[0].label).toBe('项目：#9')
  })

  it('空会话列表返回空数组（不产生空组）', () => {
    expect(groupConversationsByProject([], [{ id: 1, name: '孤儿项目' }], NOW)).toEqual([])
  })

  it('updatedAt 缺失或非法的会话按最旧处理、不抛错', () => {
    const groups = groupConversationsByProject(
      [
        { id: 1, title: '坏时间', resourceType: 'project', resourceId: '69', updatedAt: 'not-a-date' },
        conv(2, '3', '2026-12-18T08:00:00Z'),
      ],
      [{ id: 69, name: '数据安全' }, { id: 3, name: '支付平台' }],
      NOW,
    )

    // 3 组（有效时间）排在 69 组（时间非法视为最旧）之前；两组都会出现
    expect(groups.map((g) => g.key)).toEqual(['3', '69'])
    expect(groups[1].conversations.map((c) => c.id)).toEqual([1])
  })

  it('工作区过滤语义：调用方先过滤再分组即得单组视图（组合不在此函数内做）', () => {
    // 该用例锁定「过滤 + 分组可组合」：调用方传已过滤的会话集，输出只有该项目一组
    const groups = groupConversationsByProject(
      [conv(1, '69', '2026-12-18T09:00:00Z'), conv(2, '69', '2026-12-17T09:00:00Z')],
      [{ id: 69, name: '数据安全风险评估' }],
      NOW,
    )
    expect(groups).toHaveLength(1)
    expect(groups[0].label).toBe('项目：数据安全风险评估')
  })
})
