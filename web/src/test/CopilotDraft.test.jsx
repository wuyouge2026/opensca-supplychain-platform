import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import CopilotPage from '../pages/CopilotPage'
import CopilotDrawer from '../components/CopilotDrawer'
import {
  copilotChat,
  fetchProjects,
  getCopilotStatus,
  listCopilotActions,
  listCopilotConversations,
  streamCopilotChat,
} from '../api/client'

// buildCopilotChatPayload 保留真实实现（payload 契约由既有测试锁定）；
// streamCopilotChatUpload 一并 mock：页面/抽屉的发送入口只认文件存在与否。
vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getCopilotStatus: vi.fn(),
    copilotChat: vi.fn(),
    listCopilotConversations: vi.fn(),
    listCopilotActions: vi.fn(),
    streamCopilotChat: vi.fn(),
    streamCopilotChatUpload: vi.fn(),
    fetchProjects: vi.fn(),
  }
})

/**
 * Copilot 输入框草稿持久化（2026-12-18）：
 *
 * 两个表面各自独立的 sessionStorage 键（互不覆盖）：
 * - 独立页 /copilot → `copilot.draft.page`（页面随路由卸载，路由切换/刷新都要能找回）；
 * - 抽屉 CopilotDrawer → `copilot.draft.drawer`（组件常驻，但浏览器刷新仍会丢）。
 *
 * 语义契约：
 * - 输入即写存储（无防抖，sessionStorage 写入廉价，tab 崩溃也不丢字）；
 * - 初始挂载读存储回填（未发送草稿恢复）；
 * - 发送成功（setInput('') 的乐观清空点）→ 键清除；
 * - 发送失败 → 草稿回填输入框并重新落存储（错误重试不丢字）；
 * - 切换角色 / 工作区 / 编排模式 → 输入框与存储一并清空（草稿属于被丢弃的上下文）。
 */

const PAGE_DRAFT_KEY = 'copilot.draft.page'
const DRAWER_DRAFT_KEY = 'copilot.draft.drawer'

const STATUS = { available: true, checked: true, model: 'test-model', actionsEnabled: true }

const MULTI_AGENT_STATUS = {
  ...STATUS,
  defaultAgent: 'risk',
  agents: [
    { id: 'risk', name: '风险评估助手', description: '查风险', group: 'analysis', tools: [] },
    { id: 'compliance', name: '合规评估助手', description: '查合规', group: 'analysis', tools: [] },
  ],
}

const DEEP_STATUS = {
  ...MULTI_AGENT_STATUS,
  deepAgents: ['risk'],
}

const PROJECTS = [{ id: 69, name: '数据安全风险评估' }]

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/copilot']}>
      <CopilotPage />
    </MemoryRouter>,
  )
}

async function openDrawer(status = STATUS) {
  getCopilotStatus.mockResolvedValue(status)
  render(<CopilotDrawer />)
  fireEvent.click(screen.getByLabelText('copilot-open'))
  await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
}

async function pickSelect(testId, optionTestId) {
  fireEvent.mouseDown(screen.getByTestId(testId).querySelector('[role="combobox"]'))
  await waitFor(() => expect(screen.getByTestId(optionTestId)).toBeTruthy())
  fireEvent.click(screen.getByTestId(optionTestId))
}

describe('AI 助手独立页 · 草稿持久化', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    window.sessionStorage.clear()
    getCopilotStatus.mockResolvedValue(STATUS)
    listCopilotConversations.mockResolvedValue([])
    listCopilotActions.mockResolvedValue([])
    fetchProjects.mockResolvedValue(PROJECTS)
  })

  afterEach(() => {
    delete window.matchMedia
  })

  it('输入即写入 sessionStorage（copilot.draft.page），初始为空时不写键', async () => {
    renderPage()
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    expect(window.sessionStorage.getItem(PAGE_DRAFT_KEY)).toBeNull()
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), {
      target: { value: '请针对数据安全风险评估软件发起全面扫描任务' },
    })
    expect(window.sessionStorage.getItem(PAGE_DRAFT_KEY)).toBe(
      '请针对数据安全风险评估软件发起全面扫描任务',
    )
  })

  it('卸载重挂后草稿回填输入框（路由切换/刷新找回语义）', async () => {
    const view = renderPage()
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '路由切换前的问题' } })

    view.unmount()
    renderPage()
    await waitFor(() => expect(screen.getByPlaceholderText(/输入问题/).value).toBe('路由切换前的问题'))
    expect(window.sessionStorage.getItem(PAGE_DRAFT_KEY)).toBe('路由切换前的问题')
  })

  it('发送成功后清除草稿键', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '好的，已收到。', final: true })
      onEvent({ kind: 'done', conversationId: 21, model: 'test-model' })
      return { answer: '好的，已收到。', conversationId: 21 }
    })

    renderPage()
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '发出去的问题' } })
    expect(window.sessionStorage.getItem(PAGE_DRAFT_KEY)).toBe('发出去的问题')

    fireEvent.click(screen.getByLabelText('copilot-send'))
    await waitFor(() => expect(screen.getByText(/好的，已收到/)).toBeTruthy())
    expect(window.sessionStorage.getItem(PAGE_DRAFT_KEY)).toBeNull()
  })

  it('发送失败时草稿回填输入框并保留在 sessionStorage（重试不丢字）', async () => {
    streamCopilotChat.mockRejectedValue(new Error('stream broken'))
    copilotChat.mockRejectedValue(new Error('AI 助手暂时不可用'))

    renderPage()
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '这条不能丢' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(screen.getByText('AI 助手暂时不可用')).toBeTruthy())
    expect(screen.getByPlaceholderText(/输入问题/).value).toBe('这条不能丢')
    expect(window.sessionStorage.getItem(PAGE_DRAFT_KEY)).toBe('这条不能丢')
  })

  it('切换工作区清空输入框与草稿键（草稿属于被丢弃的上下文）', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByTestId('copilot-workspace-select')).toBeTruthy())
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '绑定前的草稿' } })
    expect(window.sessionStorage.getItem(PAGE_DRAFT_KEY)).toBe('绑定前的草稿')

    await pickSelect('copilot-workspace-select', 'copilot-workspace-69')

    await waitFor(() => expect(screen.getByPlaceholderText(/输入问题/).value).toBe(''))
    expect(window.sessionStorage.getItem(PAGE_DRAFT_KEY)).toBeNull()
  })

  it('切换编排模式清空输入框与草稿键', async () => {
    getCopilotStatus.mockResolvedValue(DEEP_STATUS)
    renderPage()
    await waitFor(() => expect(screen.getByTestId('copilot-mode-select')).toBeTruthy())
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '深度模式前的草稿' } })
    expect(window.sessionStorage.getItem(PAGE_DRAFT_KEY)).toBe('深度模式前的草稿')

    await pickSelect('copilot-mode-select', 'copilot-mode-deep')

    await waitFor(() => expect(screen.getByPlaceholderText(/输入问题/).value).toBe(''))
    expect(window.sessionStorage.getItem(PAGE_DRAFT_KEY)).toBeNull()
  })

  it('切换智能体清空输入框与草稿键', async () => {
    getCopilotStatus.mockResolvedValue(MULTI_AGENT_STATUS)
    renderPage()
    await waitFor(() => expect(screen.getByTestId('copilot-agent-select')).toBeTruthy())
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '换角色前的草稿' } })
    expect(window.sessionStorage.getItem(PAGE_DRAFT_KEY)).toBe('换角色前的草稿')

    await pickSelect('copilot-agent-select', 'copilot-agent-compliance')

    await waitFor(() => expect(screen.getByPlaceholderText(/输入问题/).value).toBe(''))
    expect(window.sessionStorage.getItem(PAGE_DRAFT_KEY)).toBeNull()
  })
})

describe('AI 助手抽屉 · 草稿持久化', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    window.sessionStorage.clear()
    getCopilotStatus.mockResolvedValue(STATUS)
    listCopilotConversations.mockResolvedValue([])
    fetchProjects.mockResolvedValue(PROJECTS)
  })

  it('输入写入独立键 copilot.draft.drawer，不与页面键互相干扰', async () => {
    await openDrawer()
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '抽屉里的草稿' } })

    expect(window.sessionStorage.getItem(DRAWER_DRAFT_KEY)).toBe('抽屉里的草稿')
    expect(window.sessionStorage.getItem(PAGE_DRAFT_KEY)).toBeNull()
  })

  it('重挂后草稿回填（浏览器刷新找回语义）', async () => {
    window.sessionStorage.setItem(DRAWER_DRAFT_KEY, '刷新前的草稿')
    await openDrawer()

    expect(screen.getByPlaceholderText(/输入问题/).value).toBe('刷新前的草稿')
  })

  it('发送成功后清除草稿键', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '抽屉回答。', final: true })
      onEvent({ kind: 'done', conversationId: 31, model: 'test-model' })
      return { answer: '抽屉回答。', conversationId: 31 }
    })

    await openDrawer()
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '抽屉发送' } })
    expect(window.sessionStorage.getItem(DRAWER_DRAFT_KEY)).toBe('抽屉发送')

    fireEvent.click(screen.getByLabelText('copilot-send'))
    await waitFor(() => expect(screen.getByText(/抽屉回答/)).toBeTruthy())
    expect(window.sessionStorage.getItem(DRAWER_DRAFT_KEY)).toBeNull()
  })

  it('发送失败时草稿回填输入框并保留在 sessionStorage', async () => {
    streamCopilotChat.mockRejectedValue(new Error('stream broken'))
    copilotChat.mockRejectedValue(new Error('AI 助手暂时不可用'))

    await openDrawer()
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '抽屉失败草稿' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(screen.getByText('AI 助手暂时不可用')).toBeTruthy())
    expect(screen.getByPlaceholderText(/输入问题/).value).toBe('抽屉失败草稿')
    expect(window.sessionStorage.getItem(DRAWER_DRAFT_KEY)).toBe('抽屉失败草稿')
  })

  it('切换工作区清空输入框与草稿键', async () => {
    await openDrawer()
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '抽屉换工作区前' } })
    expect(window.sessionStorage.getItem(DRAWER_DRAFT_KEY)).toBe('抽屉换工作区前')

    await pickSelect('copilot-workspace-select', 'copilot-workspace-69')

    await waitFor(() => expect(screen.getByPlaceholderText(/输入问题/).value).toBe(''))
    expect(window.sessionStorage.getItem(DRAWER_DRAFT_KEY)).toBeNull()
  })

  it('切换编排模式清空输入框与草稿键', async () => {
    await openDrawer(DEEP_STATUS)
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '抽屉换模式前' } })
    expect(window.sessionStorage.getItem(DRAWER_DRAFT_KEY)).toBe('抽屉换模式前')

    await pickSelect('copilot-mode-select', 'copilot-mode-deep')

    await waitFor(() => expect(screen.getByPlaceholderText(/输入问题/).value).toBe(''))
    expect(window.sessionStorage.getItem(DRAWER_DRAFT_KEY)).toBeNull()
  })

  it('切换智能体清空输入框与草稿键', async () => {
    await openDrawer(MULTI_AGENT_STATUS)
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '抽屉换角色前' } })
    expect(window.sessionStorage.getItem(DRAWER_DRAFT_KEY)).toBe('抽屉换角色前')

    await pickSelect('copilot-agent-select', 'copilot-agent-compliance')

    await waitFor(() => expect(screen.getByPlaceholderText(/输入问题/).value).toBe(''))
    expect(window.sessionStorage.getItem(DRAWER_DRAFT_KEY)).toBeNull()
  })
})
