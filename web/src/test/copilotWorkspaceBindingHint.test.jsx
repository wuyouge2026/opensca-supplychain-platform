import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import CopilotPage from '../pages/CopilotPage'
import CopilotDrawer from '../components/CopilotDrawer'
import {
  getCopilotStatus,
  listCopilotActions,
  listCopilotConversations,
  fetchProjects,
} from '../api/client'

/**
 * 工作区绑定的可见性（2026-12-18）：
 *
 * - 选了工作区时，空态出现「当前会话将关联到项目：<名字>」的提示行
 *   （testid copilot-workspace-binding-hint）——让用户在发问前就知道这条会话
 *   会挂到哪个项目下（绑定不再只是装饰）；
 * - 「不绑定」时提示行不出现；
 * - 页面与抽屉两个表面同一口径。
 */

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getCopilotStatus: vi.fn(),
    listCopilotConversations: vi.fn(),
    listCopilotActions: vi.fn(),
    fetchProjects: vi.fn(),
  }
})

const STATUS = { available: true, checked: true, model: 'test-model', actionsEnabled: true }
const PROJECTS = [{ id: 69, name: '数据安全风险评估' }]

describe('工作区绑定提示 · 页面', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    getCopilotStatus.mockResolvedValue(STATUS)
    listCopilotConversations.mockResolvedValue([])
    listCopilotActions.mockResolvedValue([])
    fetchProjects.mockResolvedValue(PROJECTS)
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('选工作区后空态显示「当前会话将关联到项目：<名字>」', async () => {
    render(
      <MemoryRouter initialEntries={['/copilot']}>
        <CopilotPage />
      </MemoryRouter>,
    )
    await waitFor(() => expect(screen.getByTestId('copilot-workspace-select')).toBeTruthy())

    const select = screen.getByTestId('copilot-workspace-select')
    fireEvent.mouseDown(select.querySelector('[role="combobox"]'))
    fireEvent.click(screen.getByTestId('copilot-workspace-69'))

    await waitFor(() => expect(screen.getByTestId('copilot-workspace-binding-hint')).toBeTruthy())
    expect(screen.getByTestId('copilot-workspace-binding-hint').textContent).toContain(
      '当前会话将关联到项目：数据安全风险评估',
    )
  })

  it('不绑定时提示行不出现', async () => {
    render(
      <MemoryRouter initialEntries={['/copilot']}>
        <CopilotPage />
      </MemoryRouter>,
    )
    await waitFor(() => expect(screen.getByTestId('copilot-workspace-select')).toBeTruthy())
    expect(screen.queryByTestId('copilot-workspace-binding-hint')).toBeNull()
  })
})

describe('工作区绑定提示 · 抽屉', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.clear()
    getCopilotStatus.mockResolvedValue({ available: true, model: 'test-model' })
    listCopilotConversations.mockResolvedValue([])
    fetchProjects.mockResolvedValue(PROJECTS)
  })

  it('选工作区后空态显示绑定提示行', async () => {
    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(screen.getByTestId('copilot-workspace-select')).toBeTruthy())

    const select = screen.getByTestId('copilot-workspace-select')
    fireEvent.mouseDown(select.querySelector('[role="combobox"]'))
    fireEvent.click(screen.getByTestId('copilot-workspace-69'))

    await waitFor(() => expect(screen.getByTestId('copilot-workspace-binding-hint')).toBeTruthy())
    expect(screen.getByTestId('copilot-workspace-binding-hint').textContent).toContain(
      '数据安全风险评估',
    )
  })

  it('不绑定时提示行不出现', async () => {
    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(screen.getByTestId('copilot-workspace-select')).toBeTruthy())
    expect(screen.queryByTestId('copilot-workspace-binding-hint')).toBeNull()
  })
})
