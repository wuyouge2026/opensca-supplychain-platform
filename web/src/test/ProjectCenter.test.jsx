import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import ProjectCenter from '../pages/ProjectCenter'
import { fetchProjects, upsertProject } from '../api/client'
import { changeProjectStatus } from '../api/projects'

vi.mock('../hooks/usePermissions', () => ({
  usePermissions: () => ({ permissions: [], loading: false, has: () => true }),
}))
vi.mock('../api/client', () => ({
  getActiveCustomerId: () => '',
  setActiveCustomerId: vi.fn(),
  ACTIVE_CUSTOMER_EVENT: 'activecustomerchanged',
  ACTIVE_CUSTOMER_KEY: 'activeCustomerId',
  fetchProjects: vi.fn(),
  upsertProject: vi.fn(),
  fetchCustomers: vi.fn().mockResolvedValue([]),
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

// 「新建项目」按钮曾经是个没有任何 onClick 的死按钮（点了没反应）。
// 这里锁定修复后的契约：必须打开表单、前端先拦空名称、只提交后端定义的白名单字段、
// 成功后关闭弹窗并刷新列表、失败时展示服务端可读错误且不关闭弹窗。
// P1 六态：创建后自动激活（DRAFT→ACTIVE），列表带状态列。

const SEED = [
  { id: 1, name: 'seed-project-t1', code: 'seed-project-t1', status: 'ACTIVE' },
  { id: 2, name: 'draft-project-t2', code: 'draft-project-t2', status: 'DRAFT' },
]

function renderPage() {
  return render(
    <MemoryRouter>
      <ProjectCenter />
    </MemoryRouter>,
  )
}

async function openDialog() {
  renderPage()
  await waitFor(() => expect(fetchProjects).toHaveBeenCalled())
  fireEvent.click(screen.getByLabelText('project-create-open'))
  return screen.getByRole('dialog')
}

describe('项目中心 · 新建项目', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchProjects.mockResolvedValue(SEED)
  })

  it('点击"新建项目"打开表单弹窗', async () => {
    const dialog = await openDialog()

    expect(dialog).toBeTruthy()
    expect(screen.getByLabelText(/项目名称/)).toBeTruthy()
    expect(screen.getByLabelText('project-create-submit')).toBeTruthy()
  })

  it('项目名称为空时前端拦下，不发请求', async () => {
    await openDialog()

    fireEvent.click(screen.getByLabelText('project-create-submit'))

    await waitFor(() => expect(screen.getByText('请输入项目名称')).toBeTruthy())
    expect(upsertProject).not.toHaveBeenCalled()
  })

  it('提交时只发送后端白名单字段，成功后关闭弹窗并刷新列表', async () => {
    upsertProject.mockResolvedValue({ id: 9, name: '新项目A' })
    await openDialog()

    fireEvent.change(screen.getByLabelText(/项目名称/), { target: { value: '  新项目A  ' } })
    fireEvent.change(screen.getByLabelText('项目编号'), { target: { value: 'new-a' } })
    fireEvent.change(screen.getByLabelText('供应商'), { target: { value: '某供应商' } })
    fireEvent.change(screen.getByLabelText('负责人'), { target: { value: 'zhangsan' } })
    fireEvent.change(screen.getByLabelText('项目说明'), { target: { value: '用于验证' } })
    fireEvent.click(screen.getByLabelText('project-create-submit'))

    await waitFor(() => expect(upsertProject).toHaveBeenCalledTimes(1))
    // 2026-11 多客户隔离：白名单新增 customerId（表单未选且无激活客户时为 null）
    expect(upsertProject.mock.calls[0][0]).toEqual({
      name: '新项目A',
      code: 'new-a',
      supplierName: '某供应商',
      owner: 'zhangsan',
      description: '用于验证',
      customerId: null,
    })
    // 创建成功后：弹窗关闭 + 重新拉列表 + 成功提示
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await waitFor(() => expect(fetchProjects).toHaveBeenCalledTimes(2))
    expect(screen.getByText(/项目「新项目A」已创建/)).toBeTruthy()
  })

  it('创建失败时展示可读错误且不关闭弹窗', async () => {
    upsertProject.mockRejectedValue(new Error('项目名称不能为空'))
    await openDialog()

    fireEvent.change(screen.getByLabelText(/项目名称/), { target: { value: 'X' } })
    fireEvent.click(screen.getByLabelText('project-create-submit'))

    await waitFor(() => expect(screen.getByText('项目名称不能为空')).toBeTruthy())
    expect(screen.getByRole('dialog')).toBeTruthy()
  })

  it('列表加载失败时展示可读错误而不是空白页', async () => {
    fetchProjects.mockRejectedValue(new Error('项目数据加载失败'))

    renderPage()

    await waitFor(() => expect(screen.getByText('项目数据加载失败')).toBeTruthy())
  })

  it('列表带项目状态列（六态中文标签）', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByTestId('project-status-cell-1')).toBeTruthy())
    expect(screen.getByTestId('project-status-cell-1').textContent).toBe('进行中')
    expect(screen.getByTestId('project-status-cell-2').textContent).toBe('草稿')
    expect(screen.getByText('状态')).toBeTruthy()
  })

  it('创建成功后自动激活（DRAFT→ACTIVE），失败不阻断创建流程', async () => {
    upsertProject.mockResolvedValue({ id: 9, name: '新项目A' })
    // 首次自动激活失败（网络抖动）：不应让用户看到创建失败
    changeProjectStatus.mockRejectedValueOnce(new Error('激活超时'))
    await openDialog()

    fireEvent.change(screen.getByLabelText(/项目名称/), { target: { value: '新项目A' } })
    fireEvent.click(screen.getByLabelText('project-create-submit'))

    await waitFor(() => expect(changeProjectStatus).toHaveBeenCalledWith(9, {
      status: 'ACTIVE',
      reason: '创建后自动激活',
    }))
    // 弹窗关闭 + 列表刷新照常
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(screen.getByText(/项目「新项目A」已创建/)).toBeTruthy()
  })
})