import React from 'react'
import { render, screen, waitFor, fireEvent, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import RemediationPlans, { isPlanOverdue } from '../pages/RemediationPlans'
import { fetchProjects } from '../api/client'
import {
  changeRemediationPlanStatus,
  createRemediationPlan,
  listRemediationPlans,
  updateRemediationPlan,
} from '../api/remediation'
import { PAGE_ROUTES, ALL_ROUTE_PATHS } from '../routes/registry'
import { navGroups } from '../components/navGroups'

const { mockHasPermission } = vi.hoisted(() => ({ mockHasPermission: vi.fn() }))

vi.mock('../hooks/usePermissions', () => ({
  usePermissions: () => ({
    permissions: [],
    roles: [],
    isAdmin: false,
    loading: false,
    has: mockHasPermission,
  }),
}))
vi.mock('../api/client', () => ({
  fetchProjects: vi.fn(),
}))
vi.mock('../api/remediation', () => ({
  listRemediationPlans: vi.fn(),
  createRemediationPlan: vi.fn(),
  updateRemediationPlan: vi.fn(),
  changeRemediationPlanStatus: vi.fn(),
}))

const PROJECTS = [{ id: 101, name: '支付平台' }]

const OPEN_PLAN = {
  id: 501,
  projectId: 101,
  findingId: 301,
  assetId: null,
  title: '升级 lodash',
  strategy: 'MITIGATE',
  owner: '张三',
  dueDate: '2026-12-31',
  status: 'OPEN',
  measures: '升级到 4.17.21',
  verificationNote: null,
  createdBy: 'alice',
  verifiedBy: null,
  verifiedAt: null,
  overdue: false,
  createdAt: '2026-12-15T10:00:00Z',
  updatedAt: '2026-12-15T10:00:00Z',
}

const OVERDUE_PLAN = {
  ...OPEN_PLAN,
  id: 502,
  title: '轮换密钥',
  strategy: 'ACCEPT',
  owner: '李四',
  dueDate: '2026-12-01',
  status: 'IN_PROGRESS',
  measures: '轮换并复核',
  overdue: true,
}

const LIST_RESULT = {
  items: [OPEN_PLAN, OVERDUE_PLAN],
  total: 2,
  byStatus: { OPEN: 1, IN_PROGRESS: 1, DONE: 2, VERIFIED: 0, CLOSED: 0 },
  overdue: 1,
  matched: 2,
}

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/remediation-plans']}>
      <RemediationPlans />
    </MemoryRouter>,
  )
}

beforeEach(() => {
  vi.clearAllMocks()
  mockHasPermission.mockImplementation((code) => code === 'remediation:manage')
  fetchProjects.mockResolvedValue(PROJECTS)
  listRemediationPlans.mockResolvedValue(LIST_RESULT)
})

describe('整改计划 · 列表与汇总', () => {
  it('渲染整改计划字段，并用服务端 byStatus 与 overdue 展示汇总和逾期标记', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByText('升级 lodash')).toBeTruthy())
    await waitFor(() =>
      expect(
        within(screen.getByTestId('remediation-plan-row-501')).getByText('支付平台'),
      ).toBeTruthy(),
    )
    expect(screen.getByText('缓解')).toBeTruthy()
    expect(screen.getByText('接受')).toBeTruthy()
    expect(screen.getByText('张三')).toBeTruthy()
    expect(screen.getByText('2026-12-31')).toBeTruthy()
    expect(screen.getByText('升级到 4.17.21')).toBeTruthy()
    expect(screen.getByText('轮换并复核')).toBeTruthy()

    expect(screen.getByTestId('remediation-summary-OPEN').textContent).toContain('1')
    expect(screen.getByTestId('remediation-summary-IN_PROGRESS').textContent).toContain('1')
    // 列表中没有 DONE 行，但计数来自 byStatus，仍必须显示 2
    expect(screen.getByTestId('remediation-summary-DONE').textContent).toContain('2')
    expect(screen.getByTestId('remediation-summary-overdue').textContent).toContain('1')

    const overdueRow = screen.getByTestId('remediation-plan-row-502')
    expect(within(overdueRow).getByText('已逾期')).toBeTruthy()
    const normalRow = screen.getByTestId('remediation-plan-row-501')
    expect(within(normalRow).queryByText('已逾期')).toBeNull()

    expect(listRemediationPlans).toHaveBeenCalledWith({})
  })

  it('仅看逾期通过服务端 overdue=true 过滤', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('升级 lodash')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('仅看逾期'))

    await waitFor(() => expect(listRemediationPlans).toHaveBeenLastCalledWith({ overdue: true }))
  })

  it('项目与状态筛选交给服务端', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('升级 lodash')).toBeTruthy())

    fireEvent.mouseDown(screen.getByLabelText('remediation-filter-project'))
    fireEvent.click(await screen.findByRole('option', { name: '支付平台' }))
    await waitFor(() =>
      expect(listRemediationPlans).toHaveBeenLastCalledWith({ projectId: '101' }),
    )

    fireEvent.mouseDown(screen.getByLabelText('remediation-filter-status'))
    fireEvent.click(await screen.findByRole('option', { name: '进行中' }))
    await waitFor(() =>
      expect(listRemediationPlans).toHaveBeenLastCalledWith({
        projectId: '101',
        status: 'IN_PROGRESS',
      }),
    )
  })

  it('API 未给出 overdue 标记时按 dueDate 本地计算，终态不算逾期', () => {
    const today = new Date('2026-12-15T12:00:00')
    expect(isPlanOverdue({ dueDate: '2026-12-14', status: 'OPEN' }, today)).toBe(true)
    expect(isPlanOverdue({ dueDate: '2026-12-14', status: 'DONE' }, today)).toBe(false)
    expect(
      isPlanOverdue({ overdue: false, dueDate: '2026-01-01', status: 'OPEN' }, today),
    ).toBe(false)
  })
})

describe('整改计划 · 新建与编辑', () => {
  it('新建对话框以 projectId 和表单字段 POST 整改计划', async () => {
    createRemediationPlan.mockResolvedValue({ ...OPEN_PLAN, id: 600 })
    renderPage()
    await waitFor(() => expect(screen.getByText('升级 lodash')).toBeTruthy())
    await waitFor(() =>
      expect(
        within(screen.getByTestId('remediation-plan-row-501')).getByText('支付平台'),
      ).toBeTruthy(),
    )

    fireEvent.click(screen.getByRole('button', { name: '新建整改计划' }))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())

    fireEvent.change(screen.getByLabelText('remediation-title'), {
      target: { value: '升级 log4j' },
    })
    fireEvent.change(screen.getByLabelText('remediation-owner'), {
      target: { value: ' 王五 ' },
    })
    fireEvent.change(screen.getByLabelText('remediation-due-date'), {
      target: { value: '2027-01-31' },
    })
    fireEvent.change(screen.getByLabelText('remediation-measures'), {
      target: { value: ' 升级并复测 ' },
    })

    const submit = screen.getByRole('button', { name: '创建' })
    await waitFor(() => expect(submit).not.toBeDisabled())
    fireEvent.click(submit)

    await waitFor(() => expect(createRemediationPlan).toHaveBeenCalledTimes(1))
    expect(createRemediationPlan).toHaveBeenCalledWith({
      projectId: 101,
      title: '升级 log4j',
      strategy: 'MITIGATE',
      owner: '王五',
      dueDate: '2027-01-31',
      measures: '升级并复测',
    })
    await waitFor(() => expect(listRemediationPlans).toHaveBeenCalledTimes(2))
  })

  it('编辑对话框回填当前值并 PUT 内容字段', async () => {
    updateRemediationPlan.mockResolvedValue({ ...OPEN_PLAN, title: '升级 lodash 到 4.17.21' })
    renderPage()
    await waitFor(() => expect(screen.getByText('升级 lodash')).toBeTruthy())

    const row = screen.getByTestId('remediation-plan-row-501')
    fireEvent.click(within(row).getByRole('button', { name: '编辑' }))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())

    expect(screen.getByLabelText('remediation-title')).toHaveValue('升级 lodash')
    expect(screen.getByLabelText('remediation-strategy')).toHaveTextContent('缓解')
    fireEvent.change(screen.getByLabelText('remediation-title'), {
      target: { value: '升级 lodash 到 4.17.21' },
    })
    fireEvent.click(screen.getByRole('button', { name: '保存' }))

    await waitFor(() => expect(updateRemediationPlan).toHaveBeenCalledTimes(1))
    expect(updateRemediationPlan).toHaveBeenCalledWith(501, {
      title: '升级 lodash 到 4.17.21',
      strategy: 'MITIGATE',
      owner: '张三',
      dueDate: '2026-12-31',
      measures: '升级到 4.17.21',
    })
  })
})

describe('整改计划 · 状态推进', () => {
  it('只提供当前状态允许的下一状态；DONE 缺验证说明时禁用提交并提示', async () => {
    listRemediationPlans.mockResolvedValue({
      ...LIST_RESULT,
      items: [{ ...OVERDUE_PLAN, verificationNote: null }],
      total: 1,
      matched: 1,
    })
    changeRemediationPlanStatus.mockResolvedValue({
      ...OVERDUE_PLAN,
      status: 'DONE',
      verificationNote: '升级完成并通过复测',
    })
    renderPage()
    await waitFor(() => expect(screen.getByText('轮换密钥')).toBeTruthy())

    const row = screen.getByTestId('remediation-plan-row-502')
    fireEvent.click(within(row).getByRole('button', { name: '推进状态' }))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())

    fireEvent.mouseDown(screen.getByLabelText('remediation-status-target'))
    expect(await screen.findByRole('option', { name: '已完成' })).toBeTruthy()
    expect(screen.queryByRole('option', { name: '已验证' })).toBeNull()
    fireEvent.click(screen.getByRole('option', { name: '已完成' }))

    const submit = screen.getByRole('button', { name: '确认推进' })
    expect(submit).toBeDisabled()
    expect(screen.getByText(/必须填写验证说明/)).toBeTruthy()

    fireEvent.change(screen.getByLabelText('remediation-verification-note'), {
      target: { value: '升级完成并通过复测' },
    })
    expect(submit).not.toBeDisabled()
    fireEvent.click(submit)

    await waitFor(() => expect(changeRemediationPlanStatus).toHaveBeenCalledTimes(1))
    expect(changeRemediationPlanStatus).toHaveBeenCalledWith(502, {
      status: 'DONE',
      verificationNote: '升级完成并通过复测',
    })
  })

  it('后端 409 非法跃迁消息在弹窗中可读展示，且不关闭弹窗', async () => {
    listRemediationPlans.mockResolvedValue({
      ...LIST_RESULT,
      items: [OPEN_PLAN],
      total: 1,
      matched: 1,
    })
    changeRemediationPlanStatus.mockRejectedValue(
      Object.assign(
        new Error('整改计划状态不允许从 OPEN 变为 IN_PROGRESS（允许: IN_PROGRESS）'),
        { status: 409 },
      ),
    )
    renderPage()
    await waitFor(() => expect(screen.getByText('升级 lodash')).toBeTruthy())

    const row = screen.getByTestId('remediation-plan-row-501')
    fireEvent.click(within(row).getByRole('button', { name: '推进状态' }))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())
    fireEvent.click(screen.getByRole('button', { name: '确认推进' }))

    await waitFor(() =>
      expect(
        screen.getByText('整改计划状态不允许从 OPEN 变为 IN_PROGRESS（允许: IN_PROGRESS）'),
      ).toBeTruthy(),
    )
    expect(screen.getByRole('dialog')).toBeTruthy()
  })
})

describe('整改计划 · 权限与路由', () => {
  it('没有 remediation:manage 时隐藏写入口，列表仍可读', async () => {
    mockHasPermission.mockReturnValue(false)
    renderPage()

    await waitFor(() => expect(screen.getByText('升级 lodash')).toBeTruthy())
    expect(screen.queryByRole('button', { name: '新建整改计划' })).toBeNull()
    expect(screen.queryByRole('button', { name: '编辑' })).toBeNull()
    expect(screen.queryByRole('button', { name: '推进状态' })).toBeNull()
    expect(listRemediationPlans).toHaveBeenCalled()
  })

  it('注册 /remediation-plans 路由，并在「整改与防护」导航下提供整改计划入口', () => {
    const route = PAGE_ROUTES.find((item) => item.path === '/remediation-plans')
    expect(route).toBeTruthy()
    expect(route.gate).toBe('customer')
    expect(ALL_ROUTE_PATHS).toContain('/remediation-plans')

    const group = navGroups
      .flatMap((item) => item.items || [])
      .find((item) => item.label === '整改与防护')
    expect(group).toBeTruthy()
    const flatten = (items = []) =>
      items.flatMap((item) => [
        ...(item.path ? [item.path] : []),
        ...(item.children ? flatten(item.children) : []),
      ])
    expect(flatten(group.children)).toContain('/remediation-plans')
    const entry = (group.children || []).find((item) => item.path === '/remediation-plans')
    expect(entry?.label).toBe('整改计划')
  })
})
