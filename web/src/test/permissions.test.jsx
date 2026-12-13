import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, cleanup, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { Permission, hasPermission } from '../access/permissions'
import { usePermissions } from '../hooks/usePermissions'
import RiskDetail from '../pages/RiskDetail'
import { fetchCurrentUser } from '../api/client'
import request from '../sdk/request'

/**
 * 前端权限只做集合成员判定：ADMIN 的「全部权限」是服务端 /me 展开出来的数组，
 * 前端无从也无需判断角色 —— 用例名因此按「集合是否全量」表述，而不是「管理员」。
 */

vi.mock('../api/client', () => ({
  fetchCurrentUser: vi.fn(),
  createRemediationDraft: vi.fn(),
  getRemediationStatus: vi.fn(() => Promise.resolve({ checked: true, available: false })),
  updateFindingVex: vi.fn(),
}))

vi.mock('../sdk/request', () => ({
  default: { get: vi.fn(), post: vi.fn() },
}))

vi.mock('../components/AiSuggestionBadge', () => ({ default: () => null }))

const ALL_CODES = [
  'project:view', 'project:edit', 'project:delete',
  'scan:create', 'scan:view', 'scan:cancel',
  'finding:view', 'finding:review', 'finding:retest', 'finding:accept',
  'report:export', 'report:view',
  'asset:view', 'asset:edit',
  'sbom:view', 'sbom:upload',
  'supplier:view', 'compliance:view', 'audit:view',
  'user:manage', 'system:admin',
  'remediation:draft',
]

const FINDING = {
  id: 555,
  title: 'Log4j 远程代码执行漏洞',
  severity: 'high',
  componentName: 'log4j-core',
  componentVersion: '2.14.1',
  status: 'OPEN',
  scanTaskId: 38,
  createdAt: '2026-09-21T10:43:00Z',
  rawJson: {},
}

function PermissionProbe({ code }) {
  const { permissions, loading, has } = usePermissions()
  return (
    <div>
      <span data-testid="loading">{String(loading)}</span>
      <span data-testid="has">{String(has(code))}</span>
      <span data-testid="perms">{permissions.join(',')}</span>
    </div>
  )
}

function renderRiskDetail() {
  return render(
    <MemoryRouter initialEntries={['/risks/555']}>
      <Routes>
        <Route path="/risks/:riskId" element={<RiskDetail />} />
      </Routes>
    </MemoryRouter>,
  )
}

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('hasPermission（纯函数）', () => {
  it('权限集合为全量时全部通过', () => {
    for (const code of ALL_CODES) {
      expect(hasPermission(ALL_CODES, code)).toBe(true)
    }
  })

  it('普通用户只按给定集合判定（集合外的一律拒绝）', () => {
    const granted = ['scan:create']
    expect(hasPermission(granted, 'scan:create')).toBe(true)
    expect(hasPermission(granted, 'finding:review')).toBe(false)
  })

  it('granted 为 undefined / null / 空数组时返回 false 且不抛错', () => {
    for (const granted of [undefined, null, []]) {
      expect(() => hasPermission(granted, 'finding:review')).not.toThrow()
      expect(hasPermission(granted, 'finding:review')).toBe(false)
    }
  })

  it('未知权限码返回 false', () => {
    expect(hasPermission(ALL_CODES, 'finding:unknown')).toBe(false)
    expect(hasPermission(ALL_CODES, '')).toBe(false)
  })

  it('枚举包含 remediation:draft 且既有码值未被改名', () => {
    expect(Permission.REMEDIATION_DRAFT).toBe('remediation:draft')
    expect(Permission.FINDING_REVIEW).toBe('finding:review')
    expect(Permission.FINDING_RETEST).toBe('finding:retest')
    expect(Permission.SCAN_CREATE).toBe('scan:create')
    expect(Permission.SCAN_CANCEL).toBe('scan:cancel')
    expect(Permission.ASSET_EDIT).toBe('asset:edit')
    expect(Permission.PROJECT_EDIT).toBe('project:edit')
  })
})

describe('usePermissions（fail-closed）', () => {
  it('权限未加载完成前 has() 返回 false', async () => {
    let resolveMe
    fetchCurrentUser.mockImplementation(() => new Promise((resolve) => { resolveMe = resolve }))

    render(<PermissionProbe code="finding:review" />)
    expect(screen.getByTestId('loading').textContent).toBe('true')
    expect(screen.getByTestId('has').textContent).toBe('false')

    await act(async () => { resolveMe({ permissions: ['finding:review'] }) })
    await waitFor(() => expect(screen.getByTestId('loading').textContent).toBe('false'))
    expect(screen.getByTestId('has').textContent).toBe('true')
  })

  it('加载成功后只对集合内的码返回 true', async () => {
    fetchCurrentUser.mockResolvedValue({ permissions: ['finding:review'] })

    render(<PermissionProbe code="finding:review" />)
    await waitFor(() => expect(screen.getByTestId('loading').textContent).toBe('false'))
    expect(screen.getByTestId('has').textContent).toBe('true')
    expect(screen.getByTestId('perms').textContent).toBe('finding:review')

    cleanup()
    render(<PermissionProbe code="finding:retest" />)
    await waitFor(() => expect(screen.getByTestId('loading').textContent).toBe('false'))
    expect(screen.getByTestId('has').textContent).toBe('false')
  })

  it('拉取失败时 has() 持续为 false，页面不崩', async () => {
    fetchCurrentUser.mockRejectedValue(new Error('403'))

    render(<PermissionProbe code="finding:review" />)
    await waitFor(() => expect(screen.getByTestId('loading').textContent).toBe('false'))
    expect(screen.getByTestId('has').textContent).toBe('false')
    expect(screen.getByTestId('perms').textContent).toBe('')
    expect(screen.getByTestId('has')).toBeTruthy()
  })

  it('拉取失败时留下 console.warn，避免只剩「按钮都不见了」这一现象', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    fetchCurrentUser.mockRejectedValue(new Error('network down'))

    render(<PermissionProbe code="finding:review" />)
    await waitFor(() => expect(screen.getByTestId('loading').textContent).toBe('false'))

    expect(warn).toHaveBeenCalled()
    expect(warn.mock.calls.flat().join(' ')).toContain('权限')
    warn.mockRestore()
  })
})

describe('RiskDetail · 动作按钮按权限隐藏（不是 disabled）', () => {
  beforeEach(() => {
    request.get.mockResolvedValue({ data: FINDING })
    request.post.mockResolvedValue({ data: { ...FINDING, status: 'CONFIRMED' } })
  })

  it('没有 finding:review / finding:retest 时四个处置按钮都不渲染', async () => {
    fetchCurrentUser.mockResolvedValue({ permissions: ['scan:create'] })

    renderRiskDetail()
    expect(await screen.findByText(FINDING.title)).toBeTruthy()

    await waitFor(() => expect(fetchCurrentUser).toHaveBeenCalled())
    expect(screen.queryByRole('button', { name: '提交复核' })).toBeNull()
    expect(screen.queryByRole('button', { name: '发起复测' })).toBeNull()
    expect(screen.queryByLabelText('confirm-finding')).toBeNull()
    expect(screen.queryByLabelText('mark-false-positive')).toBeNull()
  })

  it('有对应权限时按钮出现（复核与复测各自独立）', async () => {
    fetchCurrentUser.mockResolvedValue({ permissions: ['finding:review', 'finding:retest'] })

    renderRiskDetail()
    expect(await screen.findByRole('button', { name: '提交复核' })).toBeTruthy()
    expect(screen.getByRole('button', { name: '发起复测' })).toBeTruthy()
    expect(screen.getByLabelText('confirm-finding')).toBeTruthy()
    expect(screen.getByLabelText('mark-false-positive')).toBeTruthy()
  })

  it('只有 finding:review 时不出现「发起复测」', async () => {
    fetchCurrentUser.mockResolvedValue({ permissions: ['finding:review'] })

    renderRiskDetail()
    expect(await screen.findByRole('button', { name: '提交复核' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: '发起复测' })).toBeNull()
  })

  it('没有 remediation:draft 时不渲染「生成修复建议草稿」', async () => {
    // 草稿生成会落库，服务端已按 remediation:draft 判定；前端若照旧显示按钮，
    // 用户点下去只会拿到 403 —— 正是"宁可少显示一个按钮"要避免的情形。
    fetchCurrentUser.mockResolvedValue({ permissions: ['finding:review', 'finding:retest'] })

    renderRiskDetail()
    expect(await screen.findByText(FINDING.title)).toBeTruthy()
    await waitFor(() => expect(fetchCurrentUser).toHaveBeenCalled())
    expect(screen.queryByLabelText('generate-remediation-draft')).toBeNull()
  })

  it('有 remediation:draft 时渲染「生成修复建议草稿」', async () => {
    fetchCurrentUser.mockResolvedValue({ permissions: ['remediation:draft'] })

    renderRiskDetail()
    expect(await screen.findByLabelText('generate-remediation-draft')).toBeTruthy()
  })
})

/**
 * VEX 声明是**管理员专属**写入口（后端只有 AdminGuard，没有对应的动作权限码），
 * 所以它只能按角色集合判定（C5 / R24），不能按权限码，也不能裸判单值 role。
 */
describe('RiskDetail · VEX 声明按角色集合判管理员', () => {
  beforeEach(() => {
    request.get.mockResolvedValue({ data: FINDING })
    request.post.mockResolvedValue({ data: FINDING })
  })

  it('双角色 USER+ADMIN：VEX 可编辑', async () => {
    // 只有集合、没有单值 role：迁移后前端不该再依赖主角色字段
    fetchCurrentUser.mockResolvedValue({ roles: ['USER', 'ADMIN'], permissions: [] })
    renderRiskDetail()
    expect(await screen.findByText(/当前生效/)).toBeTruthy()
    expect(screen.getByLabelText('vex-save')).toBeEnabled()
  })

  it('仅 USER 角色：VEX 只读并说明原因', async () => {
    fetchCurrentUser.mockResolvedValue({ role: 'USER', roles: ['USER'], permissions: [] })
    renderRiskDetail()
    expect(await screen.findByText('仅管理员可修改')).toBeTruthy()
    expect(screen.getByLabelText('vex-save')).toBeDisabled()
  })

  it('旧后端只回单值 role=ADMIN：VEX 仍可编辑（降级契约）', async () => {
    fetchCurrentUser.mockResolvedValue({ role: 'ADMIN', permissions: [] })
    renderRiskDetail()
    expect(await screen.findByText(/当前生效/)).toBeTruthy()
    expect(screen.getByLabelText('vex-save')).toBeEnabled()
  })

  it('集合只有 USER、单值 role=ADMIN：VEX 只读（不裸判 role）', async () => {
    fetchCurrentUser.mockResolvedValue({ role: 'ADMIN', roles: ['USER'], permissions: [] })
    renderRiskDetail()
    expect(await screen.findByText('仅管理员可修改')).toBeTruthy()
    expect(screen.getByLabelText('vex-save')).toBeDisabled()
  })
})
