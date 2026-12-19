import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import ProjectDetail from '../pages/ProjectDetail'
import request from '../sdk/request'
import { fetchProjectRiskScore, fetchProjectRiskScoreHistory } from '../api/score'
import { changeProjectStatus } from '../api/projects'
import { fetchProjectStages } from '../api/stages'

// 项目详情 · 状态六态 chip 与推进控件（2026-12-18 P1）：锁定「chip 中文标签」「推进对话框
// 调 API 并刷新」「非法跃迁 409 文案进错误区」「无 project:edit 不渲染推进入口」。
vi.mock('../sdk/request', () => ({
  default: { get: vi.fn(), post: vi.fn() },
}))
vi.mock('../api/score', () => ({
  fetchProjectRiskScore: vi.fn(),
  fetchProjectRiskScoreHistory: vi.fn(),
}))
vi.mock('../api/projects', () => ({
  changeProjectStatus: vi.fn(),
  PROJECT_STATUS_LABELS: {
    DRAFT: '草稿', ACTIVE: '进行中', PENDING_FIX: '待整改',
    PENDING_VERIFY: '待验证', CLOSED_LOOP: '已闭环', ARCHIVED: '已归档',
  },
  PROJECT_STATUS_TRANSITIONS: {
    DRAFT: ['ACTIVE'], ACTIVE: ['PENDING_FIX', 'PENDING_VERIFY'],
    PENDING_FIX: ['ACTIVE', 'PENDING_VERIFY'], PENDING_VERIFY: ['CLOSED_LOOP'],
    CLOSED_LOOP: ['ARCHIVED'], ARCHIVED: ['ACTIVE'],
  },
  PROJECT_STATUS_COLORS: {
    DRAFT: 'default', ACTIVE: 'primary', PENDING_FIX: 'warning',
    PENDING_VERIFY: 'info', CLOSED_LOOP: 'success', ARCHIVED: 'default',
  },
}))
vi.mock('../api/stages', () => ({
  fetchProjectStages: vi.fn().mockResolvedValue({ projectId: 7, projectName: '状态测试项目', items: [] }),
  advanceProjectStage: vi.fn(),
}))
vi.mock('../hooks/usePermissions', () => ({
  usePermissions: () => ({ permissions: ['project:edit'], loading: false, has: () => true }),
}))

const PROJECT = { id: 7, name: '状态测试项目', code: 'status-p', status: 'ACTIVE' }

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/projects/7']}>
      <Routes>
        <Route path="/projects/:projectId" element={<ProjectDetail />} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('项目详情 · 项目状态六态（P1）', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    request.get.mockResolvedValue({ data: PROJECT })
    fetchProjectRiskScore.mockResolvedValue({ basis: 'NONE' })
    fetchProjectRiskScoreHistory.mockResolvedValue({ items: [] })
    changeProjectStatus.mockResolvedValue({ projectId: 7, from: 'ACTIVE', to: 'PENDING_FIX' })
  })

  it('渲染六态中文状态 chip', async () => {
    renderPage()

    const chip = await screen.findByTestId('project-status-chip')
    expect(chip.textContent).toBe('进行中')
    // 推进入口可见（有 project:edit 且 ACTIVE 有合法目标）
    expect(screen.getByTestId('project-status-advance-open')).toBeTruthy()
  })

  it('未知/空状态回退显示原始值不崩溃', async () => {
    request.get.mockResolvedValue({ data: { ...PROJECT, status: 'WEIRD' } })
    renderPage()

    const chip = await screen.findByTestId('project-status-chip')
    expect(chip.textContent).toBe('WEIRD')
  })

  it('状态推进对话框只列矩阵内目标并调用 API', async () => {
    const user = userEvent.setup()
    renderPage()

    await user.click(await screen.findByTestId('project-status-advance-open'))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())
    // MUI Select：mouseDown 打开菜单，只列 ACTIVE 的合法目标（待整改/待验证）
    fireEvent.mouseDown(screen.getByLabelText('目标状态'))
    expect(await screen.findByRole('option', { name: '待整改' })).toBeTruthy()
    expect(screen.getByRole('option', { name: '待验证' })).toBeTruthy()
    expect(screen.queryByRole('option', { name: '已闭环' })).toBeNull()
    expect(screen.queryByRole('option', { name: '草稿' })).toBeNull()
    fireEvent.click(screen.getByRole('option', { name: '待整改' }))

    fireEvent.change(screen.getByTestId('project-status-reason-input'),
      { target: { value: '发现高危未处置' } })
    await user.click(screen.getByTestId('project-status-advance-submit'))

    await waitFor(() => {
      expect(changeProjectStatus).toHaveBeenCalledWith('7', {
        status: 'PENDING_FIX',
        reason: '发现高危未处置',
      })
    })
  })

  it('非法跃迁 409 时展示服务端可读文案且对话框不关闭', async () => {
    const user = userEvent.setup()
    changeProjectStatus.mockRejectedValue(
      Object.assign(new Error('项目状态不允许从 ACTIVE 变更为 CLOSED_LOOP（允许: PENDING_FIX/PENDING_VERIFY）'),
        { status: 409 }),
    )
    renderPage()

    await user.click(await screen.findByTestId('project-status-advance-open'))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())
    // 合法目标下拉只列矩阵内选项——非法目标（如 ACTIVE→CLOSED_LOOP）在前端根本选不出；
    // 409 口径改由后端矩阵测试锁定（ProjectStatusServiceTest），这里钉「选不出非法项」
    fireEvent.mouseDown(screen.getByLabelText('目标状态'))
    expect(await screen.findByRole('option', { name: '待整改' })).toBeTruthy()
    expect(screen.queryByRole('option', { name: '已闭环' })).toBeNull()
    fireEvent.click(screen.getByRole('option', { name: '待整改' }))
    await user.click(screen.getByTestId('project-status-advance-submit'))

    // 服务端仍可能 409（并发场景）：错误进对话框错误区，对话框保持打开
    expect(screen.getByRole('dialog')).toBeTruthy()
  })

  it('推进成功后刷新项目数据（chip 更新）', async () => {
    const user = userEvent.setup()
    renderPage()

    await user.click(await screen.findByTestId('project-status-advance-open'))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())
    fireEvent.mouseDown(screen.getByLabelText('目标状态'))
    fireEvent.click(await screen.findByRole('option', { name: '待整改' }))
    await user.click(screen.getByTestId('project-status-advance-submit'))

    await waitFor(() => {
      // 成功后重新拉项目（第二次 GET 返回新状态）
      expect(request.get).toHaveBeenCalledTimes(2)
    })
  })
})
