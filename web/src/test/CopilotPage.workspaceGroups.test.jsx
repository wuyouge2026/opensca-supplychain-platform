import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import CopilotPage from '../pages/CopilotPage'
import {
  deleteCopilotConversation,
  getCopilotStatus,
  listCopilotActions,
  listCopilotConversations,
  fetchProjects,
} from '../api/client'

/**
 * AI 助手页 · 历史会话按项目分组（2026-12-18）：
 *
 * - 会话按其资源绑定分组：项目组标题「项目：<名字>」，「未绑定」组兜底
 *   resource_type='none' 的会话——即「每个项目里的会话都展示在项目里」；
 * - 工作区过滤与分组可组合：选了工作区后列表只拉该项目的会话，视图里只有该组；
 * - 行内既有动作（进入/删除）保持原 testid/aria 不变。
 */

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getCopilotStatus: vi.fn(),
    listCopilotConversations: vi.fn(),
    listCopilotActions: vi.fn(),
    fetchProjects: vi.fn(),
    deleteCopilotConversation: vi.fn(),
  }
})

const STATUS = { available: true, checked: true, model: 'test-model', actionsEnabled: true }

const PROJECTS = [
  { id: 69, name: '数据安全风险评估' },
  { id: 3, name: '支付平台' },
]

/** 服务端会话行：带资源绑定字段。 */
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

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/copilot']}>
      <CopilotPage />
    </MemoryRouter>,
  )
}

describe('AI 助手页 · 历史会话按项目分组', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    getCopilotStatus.mockResolvedValue(STATUS)
    listCopilotActions.mockResolvedValue([])
    fetchProjects.mockResolvedValue(PROJECTS)
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('渲染项目分组与未绑定分组，组内会话行保持原 aria', async () => {
    listCopilotConversations.mockResolvedValue([
      conv(101, 'project', '69', '评估数据安全', 1),
      conv(102, 'project', '69', '数据安全续聊', 5),
      conv(103, 'project', '3', '支付平台调研', 2),
      conv(104, 'none', '', '通用问答', 0.5),
    ])

    renderPage()

    await waitFor(() => expect(screen.getByTestId('copilot-history-section-69')).toBeTruthy())
    expect(screen.getByTestId('copilot-history-section-3')).toBeTruthy()
    expect(screen.getByTestId('copilot-history-section-__ungrouped__')).toBeTruthy()
    expect(screen.getByText('项目：数据安全风险评估')).toBeTruthy()
    expect(screen.getByText('项目：支付平台')).toBeTruthy()
    expect(screen.getByText('未绑定')).toBeTruthy()
    // 行仍可进入/删除：aria 与删除按钮不变
    expect(screen.getByLabelText('copilot-conversation-101')).toBeTruthy()
    expect(screen.getByLabelText('copilot-conversation-delete-104')).toBeTruthy()
    // 同一会话只出现一次（分组不复制行）
    expect(screen.getAllByLabelText('copilot-conversation-101')).toHaveLength(1)
  })

  it('工作区过滤与分组组合：过滤后只显示该项目的分组', async () => {
    listCopilotConversations
      // 初次无过滤：混合列表
      .mockResolvedValueOnce([
        conv(101, 'project', '69', '评估数据安全', 1),
        conv(104, 'none', '', '通用问答', 0.5),
      ])
      // 选工作区 69 后：只拉 69 的会话
      .mockResolvedValueOnce([
        conv(101, 'project', '69', '评估数据安全', 1),
        conv(102, 'project', '69', '数据安全续聊', 5),
      ])

    renderPage()
    await waitFor(() => expect(screen.getByTestId('copilot-history-section-__ungrouped__')).toBeTruthy())

    // 工具栏选择工作区 69
    const select = screen.getByTestId('copilot-workspace-select')
    fireEvent.mouseDown(select.querySelector('[role="combobox"]'))
    fireEvent.click(screen.getByTestId('copilot-workspace-69'))

    await waitFor(() => {
      expect(listCopilotConversations).toHaveBeenLastCalledWith(
        30, { resourceType: 'project', resourceId: '69' },
      )
    })
    await waitFor(() => {
      expect(screen.queryByTestId('copilot-history-section-__ungrouped__')).toBeNull()
    })
    expect(screen.getByTestId('copilot-history-section-69')).toBeTruthy()
    expect(screen.queryByTestId('copilot-history-section-3')).toBeNull()
    expect(screen.getByText('项目：数据安全风险评估')).toBeTruthy()
  })

  it('删除动作在分组视图内照常工作', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true)
    listCopilotConversations
      .mockResolvedValueOnce([conv(104, 'none', '', '通用问答', 0.5)])
      .mockResolvedValueOnce([])
    deleteCopilotConversation.mockResolvedValue({})

    renderPage()
    await waitFor(() => expect(screen.getByLabelText('copilot-conversation-delete-104')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('copilot-conversation-delete-104'))
    await waitFor(() => expect(deleteCopilotConversation).toHaveBeenCalledWith(104))
    await waitFor(() => {
      expect(screen.queryByTestId('copilot-history-section-__ungrouped__')).toBeNull()
    })
    confirmSpy.mockRestore()
  })

  it('无会话时保持原空态文案，不渲染任何分组', async () => {
    listCopilotConversations.mockResolvedValue([])
    renderPage()
    await waitFor(() => expect(screen.getByText(/还没有历史对话/)).toBeTruthy())
    expect(screen.queryByTestId('copilot-history-section-__ungrouped__')).toBeNull()
  })
})
