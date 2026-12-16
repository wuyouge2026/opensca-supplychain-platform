import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import CopilotDrawer, { resolveContext, formatConversationTime } from '../components/CopilotDrawer'
import {
  copilotChat,
  getCopilotStatus,
  listCopilotConversations,
  getCopilotConversation,
  deleteCopilotConversation,
  clearCopilotConversations,
} from '../api/client'

// buildCopilotChatPayload 保留真实实现：它承载"前端不上传对话内容"这一契约，
// 用真实实现才能验证 payload 里确实没有 history 字段。
vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getCopilotStatus: vi.fn(),
    copilotChat: vi.fn(),
    listCopilotConversations: vi.fn(),
    getCopilotConversation: vi.fn(),
    deleteCopilotConversation: vi.fn(),
    clearCopilotConversations: vi.fn(),
  }
})

describe('AI Copilot 浮层', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('大模型未配置时明确置灰并给出引导', async () => {
    getCopilotStatus.mockResolvedValue({ available: false, checked: true })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))

    await waitFor(() => expect(screen.getByText(/大模型未启用或未配置/)).toBeTruthy())
    expect(screen.getByPlaceholderText(/未配置大模型/)).toBeDisabled()
  })

  it('发送问题后调用接口并渲染回答（只传页面与资源标识，不传业务数据）', async () => {
    getCopilotStatus.mockResolvedValue({ available: true, model: 'test-model' })
    copilotChat.mockResolvedValue({
      answer: '该风险为低危，建议升级组件后发起复测。',
      contextSummary: { type: 'none' },
    })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    const input = screen.getByPlaceholderText(/输入问题/)
    fireEvent.change(input, { target: { value: '这个风险怎么修？' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(copilotChat).toHaveBeenCalledTimes(1))
    const payload = copilotChat.mock.calls[0][0]
    expect(payload.question).toBe('这个风险怎么修？')
    expect(payload.resourceType).toBe('none')
    // 关键契约：payload 里不得出现 history（对话历史以服务端为真相源）
    // V36 起新增 mode/hitl/channelId 三参（缺省 single/true/null）
    expect(Object.keys(payload).sort()).toEqual([
      'agentId', 'channelId', 'conversationId', 'hitl', 'mode', 'page', 'question',
      'resourceId', 'resourceType',
    ])
    expect(payload.mode).toBe('single')
    expect(payload.hitl).toBe(true)
    expect(payload.channelId).toBeNull()
    expect(payload).not.toHaveProperty('history')

    await waitFor(() => expect(screen.getByText(/该风险为低危/)).toBeTruthy())
  })

  it('回答里带工具调用轨迹时，用户能看见“查了什么”', async () => {
    getCopilotStatus.mockResolvedValue({ available: true, model: 'test-model' })
    copilotChat.mockResolvedValue({
      answer: '该项目共 7 条风险，其中 2 条可达。',
      toolCalls: [
        { tool: 'findings.stats', args: '{projectId=3}', ok: true, rows: 7 },
        { tool: 'checklist.summary', ok: false, error: '作业不存在' },
      ],
    })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    const input = screen.getByPlaceholderText(/输入问题/)
    fireEvent.change(input, { target: { value: '有几个风险？' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    // 工具调用必须对用户可见（便于信任与排错），失败也要如实展示
    await waitFor(() => expect(screen.getByText(/已查询 findings\.stats（7 条）/)).toBeTruthy())
    expect(screen.getByText(/checklist\.summary：查询失败（作业不存在）/)).toBeTruthy()
  })

  it('接口失败时展示可读错误', async () => {
    getCopilotStatus.mockResolvedValue({ available: true })
    copilotChat.mockRejectedValue(new Error('AI 大模型未启用或未配置'))

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: 'hello' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(screen.getByText(/AI 大模型未启用或未配置/)).toBeTruthy())
  })

  it('按路径推断上下文（服务端据此取数）', () => {
    expect(resolveContext('/risks/12')).toEqual({ resourceType: 'finding', resourceId: '12' })
    expect(resolveContext('/findings/7')).toEqual({ resourceType: 'finding', resourceId: '7' })
    expect(resolveContext('/projects/3')).toEqual({ resourceType: 'project', resourceId: '3' })
    expect(resolveContext('/scans/9')).toEqual({ resourceType: 'scan', resourceId: '9' })
    // 非资源页：协议字段是 resourceType/resourceId，另带 page（提示词组 key）。
    // 只钉住协议字段，避免把提示词组名变化误判成回归。
    expect(resolveContext('/')).toEqual(
      expect.objectContaining({ resourceType: 'none', resourceId: '' }),
    )
    expect(resolveContext('/sbom/abc')).toEqual(
      expect.objectContaining({ resourceType: 'none', resourceId: '' }),
    )
  })

  // ── 对话历史 ──────────────────────────────────────────

  it('留存为 0（历史关闭）时不渲染历史入口，开启时才渲染', async () => {
    getCopilotStatus.mockResolvedValue({ available: true, historyEnabled: false })
    const first = render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    expect(screen.queryByLabelText('copilot-history')).toBeNull()
    expect(listCopilotConversations).not.toHaveBeenCalled()
    first.unmount()

    getCopilotStatus.mockResolvedValue({ available: true, historyEnabled: true, retentionDays: 30 })
    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(screen.getByLabelText('copilot-history')).toBeTruthy())
  })

  it('从历史打开会话后，续聊只提交 conversationId（不上传对话内容）', async () => {
    getCopilotStatus.mockResolvedValue({ available: true, historyEnabled: true })
    listCopilotConversations.mockResolvedValue([
      { id: 12, title: '这个风险怎么修？', messageCount: 2, updatedAt: new Date().toISOString() },
    ])
    getCopilotConversation.mockResolvedValue({
      id: 12,
      messages: [
        { id: 1, role: 'user', content: '这个风险怎么修？' },
        { id: 2, role: 'assistant', content: '建议升级组件。' },
      ],
    })
    copilotChat.mockResolvedValue({ answer: '继续回答', conversationId: 12 })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    fireEvent.click(screen.getByLabelText('copilot-history'))
    await waitFor(() => expect(screen.getByLabelText('copilot-conversation-12')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('copilot-conversation-12'))
    await waitFor(() => expect(screen.getByText(/建议升级组件。/)).toBeTruthy())

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '那要怎么操作？' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(copilotChat).toHaveBeenCalledTimes(1))
    const payload = copilotChat.mock.calls[0][0]
    expect(payload.conversationId).toBe(12)
    expect(payload.question).toBe('那要怎么操作？')
    expect(payload).not.toHaveProperty('history')
  })

  it('删除历史会话需二次确认，确认后调用接口并刷新列表', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true)
    getCopilotStatus.mockResolvedValue({ available: true, historyEnabled: true })
    listCopilotConversations
      .mockResolvedValueOnce([{ id: 7, title: 'A', messageCount: 2, updatedAt: '' }])
      .mockResolvedValueOnce([])
    deleteCopilotConversation.mockResolvedValue({})

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    fireEvent.click(screen.getByLabelText('copilot-history'))
    await waitFor(() => expect(screen.getByLabelText('copilot-history-delete-7')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('copilot-history-delete-7'))

    await waitFor(() => expect(deleteCopilotConversation).toHaveBeenCalledWith(7))
    await waitFor(() => expect(screen.getByText(/还没有历史对话/)).toBeTruthy())
    confirmSpy.mockRestore()
  })

  it('取消确认时不调用删除接口', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(false)
    getCopilotStatus.mockResolvedValue({ available: true, historyEnabled: true })
    listCopilotConversations.mockResolvedValue([{ id: 7, title: 'A', messageCount: 2, updatedAt: '' }])

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    fireEvent.click(screen.getByLabelText('copilot-history'))
    await waitFor(() => expect(screen.getByLabelText('copilot-history-delete-7')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('copilot-history-delete-7'))

    expect(deleteCopilotConversation).not.toHaveBeenCalled()
    confirmSpy.mockRestore()
  })

  it('清空我的全部对话需要确认，确认后调用接口', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true)
    getCopilotStatus.mockResolvedValue({ available: true, historyEnabled: true })
    listCopilotConversations
      .mockResolvedValueOnce([{ id: 7, title: 'A', messageCount: 2, updatedAt: '' }])
      .mockResolvedValueOnce([])
    clearCopilotConversations.mockResolvedValue({ deleted: 1 })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    fireEvent.click(screen.getByLabelText('copilot-history'))
    await waitFor(() => expect(screen.getByLabelText('copilot-clear-all')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('copilot-clear-all'))

    await waitFor(() => expect(clearCopilotConversations).toHaveBeenCalledTimes(1))
    confirmSpy.mockRestore()
  })

  it('历史时间展示：近 7 天用相对时间，输入非法时不崩', () => {
    const now = new Date('2026-09-17T12:00:00Z').getTime()
    expect(formatConversationTime(new Date(now - 30 * 1000).toISOString(), now)).toBe('刚刚')
    expect(formatConversationTime(new Date(now - 5 * 60000).toISOString(), now)).toBe('5 分钟前')
    expect(formatConversationTime(new Date(now - 3 * 3600000).toISOString(), now)).toBe('3 小时前')
    expect(formatConversationTime(new Date(now - 2 * 86400000).toISOString(), now)).toBe('2 天前')
    expect(formatConversationTime('', now)).toBe('')
    expect(formatConversationTime('not-a-date', now)).toBe('')
  })
})

describe('AI Copilot 浮层 · 多智能体', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('状态返回多个智能体时渲染下拉选择器，默认选中 defaultAgent', async () => {
    getCopilotStatus.mockResolvedValue({
      available: true,
      model: 'test-model',
      defaultAgent: 'risk',
      agentGroups: { analysis: '分析类', remediation: '处置类', operations: '运维类' },
      agents: [
        { id: 'risk', name: '风险评估助手', description: '查风险', group: 'analysis', tools: ['findings.stats'] },
        { id: 'compliance', name: '合规评估助手', description: '查合规', group: 'analysis', tools: ['checklist.summary'] },
        { id: 'scan', name: '扫描诊断助手', description: '查故障', group: 'operations', tools: ['scan.diagnose'] },
      ],
    })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(screen.getByTestId('copilot-agent-select')).toBeTruthy())
    // 默认角色名显示在 Select 里
    expect(screen.getByText('风险评估助手')).toBeTruthy()
  })

  it('切换智能体后发送，payload 带所选 agentId', async () => {
    getCopilotStatus.mockResolvedValue({
      available: true,
      model: 'test-model',
      defaultAgent: 'risk',
      agentGroups: { analysis: '分析类', remediation: '处置类', operations: '运维类' },
      agents: [
        { id: 'risk', name: '风险评估助手', description: '查风险', group: 'analysis', tools: ['findings.stats'] },
        { id: 'compliance', name: '合规评估助手', description: '查合规', group: 'analysis', tools: ['checklist.summary'] },
        { id: 'scan', name: '扫描诊断助手', description: '查故障', group: 'operations', tools: ['scan.diagnose'] },
      ],
    })
    copilotChat.mockResolvedValue({ answer: 'ok', contextSummary: { type: 'none' } })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(screen.getByTestId('copilot-agent-select')).toBeTruthy())

    // 展开下拉并选合规助手
    fireEvent.mouseDown(screen.getByTestId('copilot-agent-select').querySelector('[role="combobox"]')
      || screen.getByRole('combobox'))
    await waitFor(() => expect(screen.getByTestId('copilot-agent-compliance')).toBeTruthy())
    fireEvent.click(screen.getByTestId('copilot-agent-compliance'))

    const input = screen.getByPlaceholderText(/输入问题/)
    fireEvent.change(input, { target: { value: '等保评分如何？' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(copilotChat).toHaveBeenCalledTimes(1))
    expect(copilotChat.mock.calls[0][0].agentId).toBe('compliance')
  })

  it('只有单个智能体时仍渲染工具栏（角色字段是唯一项的下拉；V36 起工具栏常驻）', async () => {
    getCopilotStatus.mockResolvedValue({
      available: true,
      model: 'test-model',
      agents: [{ id: 'risk', name: '风险评估助手', description: '查风险', tools: ['findings.stats'] }],
    })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    // V36：工具栏（含角色选择器）常驻；断言下拉里只有 risk 一个角色
    fireEvent.mouseDown(screen.getByTestId('copilot-agent-select').querySelector('[role="combobox"]'))
    await waitFor(() => expect(screen.getByTestId('copilot-agent-risk')).toBeTruthy())
    expect(screen.queryByTestId('copilot-agent-scan')).toBeNull()
  })
})

describe('AI Copilot 浮层 · 智能体分组', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('下拉按后端分组渲染小节标题（分析类/运维类）', async () => {
    getCopilotStatus.mockResolvedValue({
      available: true,
      model: 'test-model',
      defaultAgent: 'risk',
      agentGroups: { analysis: '分析类', remediation: '处置类', operations: '运维类' },
      agents: [
        { id: 'risk', name: '风险评估助手', description: '查风险', group: 'analysis', tools: [] },
        { id: 'scan', name: '扫描诊断助手', description: '查故障', group: 'operations', tools: [] },
      ],
    })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(screen.getByTestId('copilot-agent-select')).toBeTruthy())

    fireEvent.mouseDown(screen.getByTestId('copilot-agent-select').querySelector('[role="combobox"]'))
    await waitFor(() => expect(screen.getByTestId('copilot-agent-group-analysis')).toBeTruthy())
    expect(screen.getByText('分析类')).toBeTruthy()
    // 空组（处置类）不渲染小节
    expect(screen.queryByTestId('copilot-agent-group-remediation')).toBeNull()
  })

  it('后端未给分组时退化为单组（不渲染小节标题，行为同改造前）', async () => {
    getCopilotStatus.mockResolvedValue({
      available: true,
      model: 'test-model',
      agents: [
        { id: 'risk', name: '风险评估助手', description: '查风险', tools: [] },
        { id: 'scan', name: '扫描诊断助手', description: '查故障', tools: [] },
      ],
    })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(screen.getByTestId('copilot-agent-select')).toBeTruthy())

    fireEvent.mouseDown(screen.getByTestId('copilot-agent-select').querySelector('[role="combobox"]'))
    await waitFor(() => expect(screen.getByTestId('copilot-agent-risk')).toBeTruthy())
    expect(screen.queryByTestId(/copilot-agent-group-/)).toBeNull()
  })
})
