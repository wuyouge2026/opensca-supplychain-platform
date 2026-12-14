import React from 'react'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import Layout from '../components/Layout'
import { recordNavClick } from '../utils/navTelemetry'
import { getCopilotStatus } from '../api/client'

/**
 * 导航栏「AI 助手」入口（2026-12-14 起是**页面项** /copilot）。
 *
 * 历史：改造前它是动作项（无 path），点击只打开右侧抽屉、不跳转、不埋点。
 * 现在它必须是正经导航：点击跳到独立页 /copilot 并计入导航埋点；右侧抽屉保留为
 * 右下角悬浮按钮的快捷入口（非受控挂载），不再由导航栏驱动——两者并存但互不打架。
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
    clearCopilotConversations: vi.fn(),
    listCopilotActions: vi.fn(),
    confirmCopilotAction: vi.fn(),
    cancelCopilotAction: vi.fn(),
  }
})

// 埋点旁路：页面项应当计入导航统计（旧断言是"动作项不计入"，随语义变更一并改写）
vi.mock('../utils/navTelemetry', () => ({
  recordNavClick: vi.fn(),
  recordNavVisit: vi.fn(),
  __esModule: true,
}))

function LocationProbe() {
  const location = useLocation()
  return <div data-testid="loc">{location.pathname}</div>
}

function renderLayout() {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <Layout mode="light">
        <LocationProbe />
      </Layout>
    </MemoryRouter>,
  )
}

describe('导航栏 · AI 助手入口', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getCopilotStatus.mockResolvedValue({ available: true, checked: true, actionsEnabled: false })
  })

  it('工作台分区里有「AI 助手」入口', () => {
    renderLayout()
    expect(screen.getByText('AI 助手')).toBeTruthy()
  })

  it('点击「AI 助手」导航到 /copilot，而不是打开抽屉', async () => {
    renderLayout()

    // 初始停在首页，抽屉未展开
    expect(screen.getByTestId('loc').textContent).toBe('/')
    expect(screen.queryByLabelText('copilot-close')).toBeNull()

    fireEvent.click(screen.getByText('AI 助手'))

    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/copilot'))
    // 关键：入口不再驱动抽屉（抽屉只能由悬浮按钮打开）
    expect(screen.queryByLabelText('copilot-close')).toBeNull()
  })

  it('页面项计入导航埋点（/copilot）', async () => {
    renderLayout()
    fireEvent.click(screen.getByText('AI 助手'))
    await waitFor(() => expect(recordNavClick).toHaveBeenCalledWith('/copilot', 'AI 助手'))
  })

  it('抽屉仍以非受控方式挂载：右下角悬浮按钮还能打开它，且不改变路由', async () => {
    renderLayout()

    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(screen.getByLabelText('copilot-close')).toBeTruthy())

    // 抽屉是浮层：打开它不占用页面路由
    expect(screen.getByTestId('loc').textContent).toBe('/')
  })
})
