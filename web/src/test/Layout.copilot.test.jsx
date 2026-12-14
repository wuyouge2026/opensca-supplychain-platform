import React from 'react'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import Layout from '../components/Layout'
import { recordNavClick } from '../utils/navTelemetry'
import { getCopilotStatus } from '../api/client'

/**
 * 导航栏「AI 助手」入口（2026-12-14）。
 *
 * 入口是动作项（无 path）：点击打开右侧 Copilot 抽屉，不跳转、不埋点。
 * 抽屉本身仍是同一个实例——导航栏入口与右下角悬浮按钮共用它，避免同时开两个对话窗。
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

// 埋点旁路：动作项不该被当成页面跳转统计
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

  it('点击「AI 助手」打开对话抽屉，而不是跳转页面', async () => {
    renderLayout()

    // 抽屉未打开前没有关闭按钮
    expect(screen.queryByLabelText('copilot-close')).toBeNull()

    fireEvent.click(screen.getByText('AI 助手'))

    await waitFor(() => expect(screen.getByLabelText('copilot-close')).toBeTruthy())
    // 关键：动作项不改变路由，用户仍停在原页面
    expect(screen.getByTestId('loc').textContent).toBe('/')
  })

  it('动作项不计入导航埋点（避免把打开面板算成页面访问）', async () => {
    renderLayout()
    fireEvent.click(screen.getByText('AI 助手'))
    await waitFor(() => expect(screen.getByLabelText('copilot-close')).toBeTruthy())
    expect(recordNavClick).not.toHaveBeenCalled()
  })

  it('关闭抽屉后可以再次从导航栏打开', async () => {
    renderLayout()

    fireEvent.click(screen.getByText('AI 助手'))
    await waitFor(() => expect(screen.getByLabelText('copilot-close')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('copilot-close'))
    await waitFor(() => expect(screen.queryByLabelText('copilot-close')).toBeNull())

    fireEvent.click(screen.getByText('AI 助手'))
    await waitFor(() => expect(screen.getByLabelText('copilot-close')).toBeTruthy())
  })
})
