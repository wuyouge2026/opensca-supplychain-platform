import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import CopilotPage from '../pages/CopilotPage'
import {
  copilotChat,
  deleteCopilotConversation,
  getCopilotConversation,
  getCopilotStatus,
  listCopilotActions,
  listCopilotConversations,
} from '../api/client'

/**
 * AI 助手独立页（2026-12-14）。
 *
 * 与右侧抽屉并存：抽屉保留原行为不动，页面是新的全屏对话面；
 * 这里锁定的是**页面自身**的契约——会话列表、发问续聊、提案卡片、智能体选择、
 * 开关关闭时的降级、后端不可达时的空态，以及窄屏下会话栏的收起。
 */

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getCopilotStatus: vi.fn(),
    copilotChat: vi.fn(),
    listCopilotConversations: vi.fn(),
    getCopilotConversation: vi.fn(),
    deleteCopilotConversation: vi.fn(),
    listCopilotActions: vi.fn(),
  }
})

/** 后端 /status 的最小可用载荷（写动作开启）。 */
const STATUS = { available: true, checked: true, model: 'test-model', actionsEnabled: true }

/** 一条待确认提案（字段与 /chat 的 proposedAction 同形）。 */
const PROPOSAL = {
  proposalId: 'p1',
  actionName: '标记为已确认',
  targetCount: 2,
  preview: [
    { findingId: 11, severity: '高危', componentName: 'lodash', title: '原型污染' },
    { findingId: 12, severity: '中危', componentName: 'axios', title: 'SSRF' },
  ],
}

const MULTI_AGENT_STATUS = {
  ...STATUS,
  defaultAgent: 'risk',
  agentGroups: { analysis: '分析类', operations: '运维类' },
  agents: [
    { id: 'risk', name: '风险评估助手', description: '查风险', group: 'analysis', tools: [] },
    { id: 'compliance', name: '合规评估助手', description: '查合规', group: 'analysis', tools: [] },
    { id: 'scan', name: '扫描诊断助手', description: '查故障', group: 'operations', tools: [] },
  ],
}

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/copilot']}>
      <CopilotPage />
    </MemoryRouter>,
  )
}

/** jsdom 没有 matchMedia：用一份固定返回「窄屏」的实现顶替，供 useMediaQuery 消费。 */
function installNarrowViewport() {
  window.matchMedia = vi.fn((query) => ({
    matches: /max-width/.test(String(query)),
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  }))
}

describe('AI 助手页 · 会话列表', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    getCopilotStatus.mockResolvedValue(STATUS)
    listCopilotConversations.mockResolvedValue([])
    listCopilotActions.mockResolvedValue([])
  })

  afterEach(() => {
    delete window.matchMedia
  })

  it('渲染历史会话列表，点击后载入该会话并高亮当前项', async () => {
    listCopilotConversations.mockResolvedValue([
      { id: 12, title: '这个风险怎么修？', messageCount: 2, updatedAt: new Date().toISOString() },
      { id: 13, title: '合规评分怎么算', messageCount: 4, updatedAt: '' },
    ])
    getCopilotConversation.mockResolvedValue({
      id: 12,
      messages: [
        { id: 1, role: 'user', content: '这个风险怎么修？' },
        { id: 2, role: 'assistant', content: '建议升级 lodash 后发起复测。' },
      ],
    })

    renderPage()

    expect(screen.getByTestId('copilot-conversations')).toBeTruthy()
    await waitFor(() => expect(screen.getByLabelText('copilot-conversation-12')).toBeTruthy())
    expect(screen.getByLabelText('copilot-conversation-13')).toBeTruthy()

    fireEvent.click(screen.getByLabelText('copilot-conversation-12'))

    await waitFor(() => expect(getCopilotConversation).toHaveBeenCalledWith(12))
    await waitFor(() => expect(screen.getByText(/建议升级 lodash 后发起复测/)).toBeTruthy())
    // 当前会话高亮：aria-current 与 MUI selected 同时生效
    const current = screen.getByLabelText('copilot-conversation-12')
    expect(current.getAttribute('aria-current')).toBe('page')
    expect(current.className).toContain('Mui-selected')
  })

  it('删除会话需二次确认，确认后调用接口并刷新列表', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true)
    listCopilotConversations
      .mockResolvedValueOnce([{ id: 12, title: '待删会话', messageCount: 2, updatedAt: '' }])
      .mockResolvedValueOnce([])
    getCopilotConversation.mockResolvedValue({ id: 12, messages: [{ role: 'user', content: 'Q' }] })
    deleteCopilotConversation.mockResolvedValue({})

    renderPage()
    await waitFor(() => expect(screen.getByLabelText('copilot-conversation-12')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('copilot-conversation-12'))
    await waitFor(() => expect(getCopilotConversation).toHaveBeenCalledWith(12))

    fireEvent.click(screen.getByLabelText('copilot-conversation-delete-12'))

    await waitFor(() => expect(deleteCopilotConversation).toHaveBeenCalledWith(12))
    await waitFor(() => expect(screen.queryByLabelText('copilot-conversation-12')).toBeNull())
    confirmSpy.mockRestore()
  })
})

describe('AI 助手页 · 对话流程', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    getCopilotStatus.mockResolvedValue(STATUS)
    listCopilotConversations.mockResolvedValue([])
    listCopilotActions.mockResolvedValue([])
  })

  afterEach(() => {
    delete window.matchMedia
  })

  it('发送问题后追加用户提问与助手回答，payload 不带对话历史', async () => {
    copilotChat.mockResolvedValue({ answer: '建议先升级组件再发起复测。', conversationId: 21 })

    renderPage()
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '这个风险怎么修？' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(copilotChat).toHaveBeenCalledTimes(1))
    const payload = copilotChat.mock.calls[0][0]
    expect(payload.question).toBe('这个风险怎么修？')
    expect(payload.conversationId).toBeNull()
    // 契约：历史以服务端为真相源，payload 里只有这些字段（V36 起新增 mode/hitl/channelId 三参）
    expect(Object.keys(payload).sort()).toEqual([
      'agentId', 'channelId', 'conversationId', 'hitl', 'mode', 'page', 'question',
      'resourceId', 'resourceType',
    ])
    // V36 缺省值：单代理 / 确认闸门开启 / 默认通道
    expect(payload.mode).toBe('single')
    expect(payload.hitl).toBe(true)
    expect(payload.channelId).toBeNull()

    await waitFor(() => expect(screen.getByText(/建议先升级组件再发起复测/)).toBeTruthy())
    expect(screen.getByText('这个风险怎么修？')).toBeTruthy()
  })

  it('回答带 proposedAction 时在消息下渲染确认卡片', async () => {
    copilotChat.mockResolvedValue({
      answer: '我可以把这两条风险标记为已确认。',
      conversationId: 21,
      proposedAction: PROPOSAL,
    })

    renderPage()
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '把这两条标记掉' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(screen.getByTestId('copilot-action-card')).toBeTruthy())
    // 沿用抽屉卡片的措辞：提案出现时数据还没变
    expect(screen.getByText(/将要执行：标记为已确认/)).toBeTruthy()
    expect(screen.getAllByTestId('copilot-action-preview-item').length).toBe(2)
  })

  it('写动作开关关闭：不渲染卡片与待确认区块，消息流仍然可用', async () => {
    getCopilotStatus.mockResolvedValue({ ...STATUS, actionsEnabled: false })
    copilotChat.mockResolvedValue({
      answer: '已经回答，不需要写动作。',
      conversationId: 21,
      proposedAction: PROPOSAL,
    })

    renderPage()
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    expect(listCopilotActions).not.toHaveBeenCalled()

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '你好' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(screen.getByText('已经回答，不需要写动作。')).toBeTruthy())
    expect(screen.queryByTestId('copilot-action-card')).toBeNull()
    expect(screen.queryByText(/待确认的动作提案/)).toBeNull()
  })

  it('内联提案与待确认列表按 proposalId 去重', async () => {
    listCopilotActions.mockResolvedValue([
      PROPOSAL,
      { proposalId: 'p2', actionName: '标记为误报', targetCount: 1, preview: [] },
    ])
    copilotChat.mockResolvedValue({
      answer: '提案已生成。',
      conversationId: 21,
      proposedAction: PROPOSAL,
    })

    renderPage()
    // 发送前：两条都在「待确认的动作提案」区
    await waitFor(() => expect(screen.getByText(/待确认的动作提案/)).toBeTruthy())
    expect(screen.getAllByTestId('copilot-action-card').length).toBe(2)
    expect(screen.getByText(/将要执行：标记为误报/)).toBeTruthy()

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '把这两条标记掉' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))
    await waitFor(() => expect(copilotChat).toHaveBeenCalledTimes(1))

    // 发送后：p1 内联到消息上，待确认区不再重复渲染它（卡片总数仍是 2，p1 只出现一次）
    await waitFor(() => expect(screen.getAllByTestId('copilot-action-card').length).toBe(2))
    expect(screen.getAllByText(/将要执行：标记为已确认/).length).toBe(1)
    expect(screen.getByText(/将要执行：标记为误报/)).toBeTruthy()
  })

  it('接口失败时展示可读错误而不是崩溃', async () => {
    copilotChat.mockRejectedValue(new Error('AI 大模型未启用或未配置'))

    renderPage()
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: 'hello' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(screen.getByText('AI 大模型未启用或未配置')).toBeTruthy())
  })
})

describe('AI 助手页 · 智能体选择', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    getCopilotStatus.mockResolvedValue(MULTI_AGENT_STATUS)
    listCopilotConversations.mockResolvedValue([])
    listCopilotActions.mockResolvedValue([])
    copilotChat.mockResolvedValue({ answer: 'ok', conversationId: 21 })
  })

  afterEach(() => {
    delete window.matchMedia
  })

  it('默认用后端声明的默认智能体，切换后下一次发送带所选 agentId 并记住选择', async () => {
    const view = renderPage()
    await waitFor(() => expect(screen.getByTestId('copilot-agent-select')).toBeTruthy())
    expect(screen.getByText('风险评估助手')).toBeTruthy()

    // V36：角色选择器收进工具栏（页面里共有 5 个 combobox），打开 agent 下拉要按 testid 定位
    fireEvent.mouseDown(screen.getByTestId('copilot-agent-select').querySelector('[role="combobox"]'))
    await waitFor(() => expect(screen.getByTestId('copilot-agent-compliance')).toBeTruthy())
    fireEvent.click(screen.getByTestId('copilot-agent-compliance'))

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '等保评分如何？' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(copilotChat).toHaveBeenCalledTimes(1))
    expect(copilotChat.mock.calls[0][0].agentId).toBe('compliance')
    expect(window.localStorage.getItem('copilot.agentId')).toBe('compliance')

    // 重新进入页面：记住的选择仍然生效
    view.unmount()
    renderPage()
    await waitFor(() => expect(screen.getByTestId('copilot-agent-select')).toBeTruthy())
    expect(screen.getByText('合规评估助手')).toBeTruthy()

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '再问一次' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))
    await waitFor(() => expect(copilotChat).toHaveBeenCalledTimes(2))
    expect(copilotChat.mock.calls[1][0].agentId).toBe('compliance')
  })
})

describe('AI 助手页 · 降级与窄屏', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    getCopilotStatus.mockResolvedValue(STATUS)
    listCopilotConversations.mockResolvedValue([])
    listCopilotActions.mockResolvedValue([])
  })

  afterEach(() => {
    delete window.matchMedia
  })

  it('后端不可达时展示可读空态、输入框禁用，且不抛错', async () => {
    getCopilotStatus.mockRejectedValue(new Error('Network Error'))
    listCopilotConversations.mockRejectedValue(new Error('Network Error'))

    renderPage()

    await waitFor(() => expect(screen.getByText(/大模型未启用或未配置/)).toBeTruthy())
    expect(screen.getByPlaceholderText(/暂不可用/)).toBeDisabled()
    expect(screen.getByText(/还没有历史对话/)).toBeTruthy()
    // 写动作开关未知/关闭时不发注定失败的提案列表请求
    expect(listCopilotActions).not.toHaveBeenCalled()
  })

  it('窄屏下左侧会话栏收进抽屉，用头部按钮打开', async () => {
    installNarrowViewport()
    listCopilotConversations.mockResolvedValue([
      { id: 12, title: '这个风险怎么修？', messageCount: 2, updatedAt: '' },
    ])

    renderPage()
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    expect(screen.queryByTestId('copilot-conversations')).toBeNull()

    fireEvent.click(screen.getByLabelText('copilot-sidebar-toggle'))
    await waitFor(() => expect(screen.getByTestId('copilot-conversations')).toBeTruthy())
    expect(screen.getByLabelText('copilot-conversation-12')).toBeTruthy()
  })
})
