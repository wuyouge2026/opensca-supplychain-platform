import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import CopilotDrawer from '../components/CopilotDrawer'
import {
  getCopilotStatus,
  listCopilotConversations,
  fetchProjects,
  deleteCopilotConversation,
} from '../api/client'

/**
 * 抽屉历史视图 · 按项目分组（2026-12-18）：
 *
 * - 打开历史后按资源绑定分组渲染：项目组标题「项目：<名字>」+「未绑定」兜底组；
 * - 组顺序：组内最新会话越新越靠前，未绑定组固定最后；
 * - 行内既有动作（进入/删除）保持原 aria/testid 不变；
 * - 工作区过滤与分组可组合（抽屉历史无过滤 UI，这里锁定分组与动作不回归）。
 */

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getCopilotStatus: vi.fn(),
    listCopilotConversations: vi.fn(),
    fetchProjects: vi.fn(),
    deleteCopilotConversation: vi.fn(),
  }
})

const STATUS = { available: true, model: 'test-model', historyEnabled: true }

const PROJECTS = [
  { id: 69, name: '数据安全风险评估' },
  { id: 3, name: '支付平台' },
]

function conv(id, resourceType, resourceId, title, ageHours) {
  return {
    id,
    title: title || `会话${id}`,
    resourceType,
    resourceId,
    messageCount: 2,
    updatedAt: new Date(Date.parse('2026-12-18T10:00:00Z') - ageHours * 3600_000).toISOString(),
  }
}

async function openHistory() {
  render(<CopilotDrawer />)
  fireEvent.click(screen.getByLabelText('copilot-open'))
  await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
  fireEvent.click(screen.getByLabelText('copilot-history'))
}

describe('CopilotDrawer · 历史按项目分组', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    getCopilotStatus.mockResolvedValue(STATUS)
    fetchProjects.mockResolvedValue(PROJECTS)
  })

  it('历史视图渲染项目分组标题与未绑定组，行动作保持原 aria', async () => {
    listCopilotConversations.mockResolvedValue([
      conv(201, 'project', '69', '评估数据安全', 1),
      conv(202, 'project', '3', '支付平台调研', 2),
      conv(203, 'none', '', '通用问答', 0.5),
    ])

    await openHistory()

    await waitFor(() => expect(screen.getByTestId('copilot-history-section-69')).toBeTruthy())
    expect(screen.getByTestId('copilot-history-section-3')).toBeTruthy()
    expect(screen.getByTestId('copilot-history-section-__ungrouped__')).toBeTruthy()
    expect(screen.getByText('项目：数据安全风险评估')).toBeTruthy()
    expect(screen.getByText('项目：支付平台')).toBeTruthy()
    expect(screen.getByText('未绑定')).toBeTruthy()
    // 行进入/删除动作保持不变
    expect(screen.getByLabelText('copilot-conversation-201')).toBeTruthy()
    expect(screen.getByLabelText('copilot-history-delete-203')).toBeTruthy()
    // 同一会话只出现一次
    expect(screen.getAllByLabelText('copilot-conversation-201')).toHaveLength(1)
  })

  it('删除动作在分组视图内照常工作', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true)
    listCopilotConversations
      .mockResolvedValueOnce([conv(203, 'none', '', '通用问答', 0.5)])
      .mockResolvedValueOnce([])
    deleteCopilotConversation.mockResolvedValue({})

    await openHistory()
    await waitFor(() => expect(screen.getByLabelText('copilot-history-delete-203')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('copilot-history-delete-203'))
    await waitFor(() => expect(deleteCopilotConversation).toHaveBeenCalledWith(203))
    await waitFor(() => {
      expect(screen.queryByTestId('copilot-history-section-__ungrouped__')).toBeNull()
    })
    confirmSpy.mockRestore()
  })

  it('历史为空时保持原空态文案', async () => {
    listCopilotConversations.mockResolvedValue([])
    await openHistory()
    await waitFor(() => expect(screen.getByText(/还没有历史对话/)).toBeTruthy())
    expect(screen.queryByTestId(/^copilot-history-section-/)).toBeNull()
  })
})
