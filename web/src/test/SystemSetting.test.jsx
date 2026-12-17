import React from 'react'
import { render, screen, waitFor, fireEvent, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import SystemSetting from '../pages/SystemSetting'
import { getSystemSettings, updateSystemSettings, listUsers, createUser, updateUser, getLibpackInfo, fetchCustomers } from '../api/client'

vi.mock('../api/client', () => ({
  getSystemSettings: vi.fn(),
  updateSystemSettings: vi.fn(),
  listUsers: vi.fn(),
  createUser: vi.fn(),
  updateUser: vi.fn(),
  getLibpackInfo: vi.fn(),
  fetchCustomers: vi.fn(),
}))

// 系统设置页原来是写死的假数据（假用户、假密钥、点不动的按钮）。
// 这里锁定：配置来自服务端、只提交白名单键、用户列表真实、不能改自己由服务端拦住时如实回显。
const SETTINGS = { token_hours: 24, audit_log_enabled: true, jwtSecretConfigured: true }
const USERS = [
  { id: 2, username: 'admin', displayName: 'Administrator', role: 'ADMIN', roles: ['ADMIN'], enabled: true, createdAt: '2026-09-17T02:28:10Z' },
  { id: 7, username: 'smoke', displayName: '冒烟用户', role: 'USER', roles: ['USER'], enabled: false, createdAt: '2026-09-18T03:00:29Z', customerId: 3 },
  { id: 8, username: 'multi', displayName: '多角色用户', role: 'ADMIN', roles: ['ADMIN', 'USER'], enabled: true, createdAt: '2026-09-18T04:00:00Z' },
]

const CUSTOMERS = [
  { id: 3, name: '华东制造集团' },
  { id: 4, name: '南方银行' },
]

/**
 * GET /system/libpack 的典型响应：声明值（manifest）+ 磁盘实测（体积/文件数）。
 * platform-rules 故意设为 present=false，用来锁定「声明的库没落盘必须显式标出来」。
 */
const LIBPACK = {
  networkMode: 'offline',
  libpackRoot: '/opt/opensca/libpack/current',
  exists: true,
  packageVersion: '2026.09.18-1',
  generatedAt: '2026-09-18T14:32:29',
  components: [
    { name: 'trivy-db', version: '2', dataDate: '2026-09-18', path: 'trivy', present: true, sizeBytes: 1503238553, fileCount: 3, modifiedAt: '2026-09-18T03:51:00Z' },
    { name: 'platform-rules', version: '2026.06.14', dataDate: '2026-06-14', path: 'platform', present: false },
  ],
  history: ['2026-09-18T14:35:00Z\tops\t2026.09.18-1\tapplied'],
}

function renderPage() {
  return render(
    <MemoryRouter>
      <SystemSetting />
    </MemoryRouter>,
  )
}

describe('系统设置 · 保存配置 / 用户管理', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    getSystemSettings.mockResolvedValue(SETTINGS)
    listUsers.mockResolvedValue(USERS)
    getLibpackInfo.mockResolvedValue(LIBPACK)
    fetchCustomers.mockResolvedValue(CUSTOMERS)
  })

  it('系统配置与用户列表都来自服务端', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByDisplayValue('24')).toBeTruthy())
    await waitFor(() => expect(screen.getByText('admin')).toBeTruthy())
    expect(screen.getByText('smoke')).toBeTruthy()
    // JWT 密钥不可改：由环境变量注入
    expect(screen.getByLabelText('JWT 密钥')).toBeDisabled()
  })

  it('保存配置只提交白名单键，并展示成功提示', async () => {
    updateSystemSettings.mockResolvedValue({ token_hours: 48, audit_log_enabled: false, jwtSecretConfigured: true })
    renderPage()
    await waitFor(() => expect(screen.getByDisplayValue('24')).toBeTruthy())

    fireEvent.change(screen.getByLabelText('Token 有效期'), { target: { value: '48' } })
    fireEvent.click(screen.getByLabelText('settings-save'))

    await waitFor(() => expect(updateSystemSettings).toHaveBeenCalledTimes(1))
    expect(updateSystemSettings.mock.calls[0][0]).toEqual({ token_hours: 48, audit_log_enabled: true })
    await waitFor(() => expect(screen.getByText(/系统配置已保存/)).toBeTruthy())
  })

  it('保存失败时展示服务端可读错误', async () => {
    updateSystemSettings.mockRejectedValue(new Error('Token 有效期必须是 1-720 之间的整数（小时）'))
    renderPage()
    await waitFor(() => expect(screen.getByDisplayValue('24')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('settings-save'))

    await waitFor(() => expect(screen.getByText(/Token 有效期必须是/)).toBeTruthy())
  })

  it('用户管理弹窗可新建用户，口令不足 8 位先拦下', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('admin')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('user-manage-open'))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())

    fireEvent.change(screen.getByLabelText('用户名'), { target: { value: 'newbie' } })
    fireEvent.change(screen.getByLabelText('初始口令'), { target: { value: 'short' } })
    fireEvent.click(screen.getByLabelText('user-create-submit'))

    await waitFor(() => expect(screen.getByText('口令至少 8 位')).toBeTruthy())
    expect(createUser).not.toHaveBeenCalled()
  })

  it('新建用户成功后刷新列表', async () => {
    createUser.mockResolvedValue({ id: 9, username: 'newbie' })
    renderPage()
    await waitFor(() => expect(screen.getByText('admin')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('user-manage-open'))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())

    fireEvent.change(screen.getByLabelText('用户名'), { target: { value: 'newbie' } })
    fireEvent.change(screen.getByLabelText('初始口令'), { target: { value: 'password123' } })
    fireEvent.click(screen.getByLabelText('new-role-ADMIN'))
    fireEvent.click(screen.getByLabelText('user-create-submit'))

    await waitFor(() => expect(createUser).toHaveBeenCalledTimes(1))
    expect(createUser).toHaveBeenCalledWith({
      username: 'newbie',
      password: 'password123',
      displayName: '',
      roles: ['USER', 'ADMIN'],
    })
    // 打开弹窗会刷新一次 + 创建成功后再刷新一次（加上首次加载共 3 次）
    await waitFor(() => expect(listUsers).toHaveBeenCalledTimes(3))
    expect(screen.getByText(/用户「newbie」已创建/)).toBeTruthy()
  })

  it('用户列表以 chips 展示全部角色（不只是主角色）', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('multi')).toBeTruthy())

    const chips = within(screen.getByTestId('user-card-roles-8'))
    expect(chips.getByText('管理员')).toBeTruthy()
    expect(chips.getByText('业务用户')).toBeTruthy()
  })

  it('编辑角色弹窗预勾选当前角色，提交发送完整数组', async () => {
    updateUser.mockResolvedValue({ id: 8 })
    renderPage()
    await waitFor(() => expect(screen.getByText('multi')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('user-manage-open'))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('user-roles-8'))
    await waitFor(() => expect(screen.getByLabelText('edit-role-ADMIN')).toBeChecked())
    expect(screen.getByLabelText('edit-role-USER')).toBeChecked()

    // 取消 USER，只保留 ADMIN：提交的必须是完整目标集合，而不是增量
    fireEvent.click(screen.getByLabelText('edit-role-USER'))
    fireEvent.click(screen.getByLabelText('user-roles-submit'))

    await waitFor(() => expect(updateUser).toHaveBeenCalledWith(8, { roles: ['ADMIN'] }))
  })

  it('自己的行角色控件禁用，并显示可见提示', async () => {
    localStorage.setItem('user', JSON.stringify({ username: 'admin', role: 'ADMIN', roles: ['ADMIN'] }))
    renderPage()
    await waitFor(() => expect(screen.getByText('admin')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('user-manage-open'))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())

    expect(screen.getByLabelText('user-roles-2')).toBeDisabled()
    expect(screen.getByText('不能修改自己的角色，请由其他管理员操作')).toBeTruthy()
    expect(screen.getByLabelText('user-roles-8')).not.toBeDisabled()
  })

  it('P2/P3/P4 拒绝时把后端消息如实展示给操作员', async () => {
    updateUser.mockRejectedValue(new Error('必须至少保留一个启用状态的管理员；请先任命另一位管理员再操作'))
    renderPage()
    await waitFor(() => expect(screen.getByText('multi')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('user-manage-open'))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('user-roles-8'))
    await waitFor(() => expect(screen.getByLabelText('edit-role-ADMIN')).toBeChecked())
    fireEvent.click(screen.getByLabelText('edit-role-ADMIN'))
    fireEvent.click(screen.getByLabelText('user-roles-submit'))

    await waitFor(() => expect(screen.getByText(/请先任命另一位管理员/)).toBeTruthy())
  })

  it('停用用户会带上目标状态，服务端拒绝时如实回显', async () => {
    updateUser.mockRejectedValue(new Error('不能修改自己的角色或启用状态，请由其他管理员操作'))
    renderPage()
    await waitFor(() => expect(screen.getByText('admin')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('user-manage-open'))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('user-toggle-2'))

    await waitFor(() => expect(updateUser).toHaveBeenCalledTimes(1))
    expect(updateUser.mock.calls[0][0]).toBe(2)
    expect(updateUser.mock.calls[0][1]).toEqual({ enabled: false })
    await waitFor(() => expect(screen.getByText(/不能修改自己的角色或启用状态/)).toBeTruthy())
  })

  it('规则库版本卡展示生效版本、各库数据日期与磁盘实测状态', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByText(/库包版本 2026\.09\.18-1/)).toBeTruthy())
    expect(screen.getByText('断网离线模式')).toBeTruthy()
    expect(screen.getByText('trivy-db')).toBeTruthy()
    expect(screen.getByText('2026-09-18')).toBeTruthy()
    expect(screen.getByText('platform-rules')).toBeTruthy()
    expect(screen.getByText('2026.06.14')).toBeTruthy()
    expect(screen.getByText('2026-06-14')).toBeTruthy()
    // 声明存在 ≠ 磁盘存在：缺盘必须显式标出来，否则运维会把「没装上」当成「已生效」
    expect(screen.getByText('缺失')).toBeTruthy()
    expect(screen.getByText(/1\.4 GB/)).toBeTruthy()
    expect(screen.getByText(/3 个文件/)).toBeTruthy()
  })

  it('未安装离线库包时给出可行动的原因与检查路径（悬空软链）', async () => {
    getLibpackInfo.mockResolvedValue({
      networkMode: 'online',
      libpackRoot: '/opt/opensca/libpack/current',
      exists: false,
      message: '未安装离线库包：软链 /opt/opensca/libpack/current 指向 /libpack/2026.09.18-1，但该目标不存在。',
      diagnosis: {
        path: '/opt/opensca/libpack/current',
        exists: false,
        isSymlink: true,
        linkTarget: '/libpack/2026.09.18-1',
        linkResolved: false,
        availableVersions: ['2026.09.18-1', '2026.09.18-2'],
      },
    })
    renderPage()

    await waitFor(() => expect(screen.getByText(/未安装离线库包/)).toBeTruthy())
    expect(screen.getByText(/检查路径：\/opt\/opensca\/libpack\/current/)).toBeTruthy()
    // 断链要说清指向哪儿、目标在不在，并给出可指回的版本——否则运维只会去重装一遂
    expect(screen.getByText('current 软链指向 /libpack/2026.09.18-1（目标不存在，链已失效）')).toBeTruthy()
    expect(screen.getByText('同级可用版本：2026.09.18-1、2026.09.18-2')).toBeTruthy()
  })

  it('库包信息读不到时如实回显错误，不伪装成已安装', async () => {
    getLibpackInfo.mockRejectedValue(new Error('仅管理员可访问该接口'))
    renderPage()

    await waitFor(() => expect(screen.getByText(/仅管理员可访问该接口/)).toBeTruthy())
  })
})

describe('系统设置 · 用户绑定客户', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    getSystemSettings.mockResolvedValue(SETTINGS)
    listUsers.mockResolvedValue(USERS)
    getLibpackInfo.mockResolvedValue(LIBPACK)
    fetchCustomers.mockResolvedValue(CUSTOMERS)
  })

  function openUserDialog() {
    renderPage()
    return waitFor(() => expect(screen.getByText('admin')).toBeTruthy()).then(() => {
      fireEvent.click(screen.getByLabelText('user-manage-open'))
      return waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())
    })
  }

  it('创建表单提供 CUSTOMER（客户用户）角色与「绑定客户（可选）」下拉', async () => {
    await openUserDialog()

    expect(screen.getByLabelText('new-role-CUSTOMER')).toBeTruthy()
    expect(screen.getByLabelText('绑定客户（可选）')).toBeTruthy()
    // 已绑定用户在行内显示客户名（按 id 从客户列表解析）
    expect(screen.getByText('客户: 华东制造集团')).toBeTruthy()
  })

  it('新建用户选择客户时提交 customerId；不选时请求体不带 customerId', async () => {
    createUser.mockResolvedValue({ id: 9, username: 'cust-user' })
    await openUserDialog()

    fireEvent.change(screen.getByLabelText('用户名'), { target: { value: 'cust-user' } })
    fireEvent.change(screen.getByLabelText('初始口令'), { target: { value: 'password123' } })
    fireEvent.mouseDown(screen.getByLabelText('绑定客户（可选）'))
    fireEvent.click(await screen.findByRole('option', { name: '华东制造集团' }))
    fireEvent.click(screen.getByLabelText('user-create-submit'))

    await waitFor(() => expect(createUser).toHaveBeenCalledTimes(1))
    expect(createUser.mock.calls[0][0]).toEqual({
      username: 'cust-user',
      password: 'password123',
      displayName: '',
      roles: ['USER'],
      customerId: 3,
    })

    // 换一个不绑定的用户：请求体不得出现 customerId 键（首次创建成功后表单已重置，需重填口令）
    createUser.mockClear()
    fireEvent.change(screen.getByLabelText('用户名'), { target: { value: 'plain-user' } })
    fireEvent.change(screen.getByLabelText('初始口令'), { target: { value: 'password123' } })
    fireEvent.mouseDown(screen.getByLabelText('绑定客户（可选）'))
    fireEvent.click(await screen.findByRole('option', { name: '不绑定' }))
    fireEvent.click(screen.getByLabelText('user-create-submit'))

    await waitFor(() => expect(createUser).toHaveBeenCalledTimes(1))
    expect(createUser.mock.calls[0][0]).not.toHaveProperty('customerId')
  })

  it('改绑：编辑弹窗展示当前绑定，选择其他客户后发送 customerId', async () => {
    updateUser.mockResolvedValue({ id: 7 })
    await openUserDialog()

    fireEvent.click(screen.getByLabelText('user-customer-7'))
    await waitFor(() => expect(screen.getByLabelText('user-customer-select')).toBeTruthy())
    expect(screen.getByText(/当前绑定：华东制造集团/)).toBeTruthy()

    fireEvent.mouseDown(screen.getByLabelText('user-customer-select'))
    fireEvent.click(await screen.findByRole('option', { name: '南方银行' }))
    fireEvent.click(screen.getByLabelText('user-customer-submit'))

    await waitFor(() => expect(updateUser).toHaveBeenCalledWith(7, { customerId: 4 }))
    // 绑定弹窗关闭（外层用户管理弹窗仍开着，只断言绑定弹窗自身）
    await waitFor(() => expect(screen.queryByText(/绑定客户 · smoke/)).toBeNull())
  })

  it('解绑：只发送 clearCustomer，不携带 customerId', async () => {
    updateUser.mockResolvedValue({ id: 7 })
    await openUserDialog()

    fireEvent.click(screen.getByLabelText('user-customer-7'))
    await waitFor(() => expect(screen.getByLabelText('user-customer-unbind')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('user-customer-unbind'))

    await waitFor(() => expect(updateUser).toHaveBeenCalledTimes(1))
    expect(updateUser.mock.calls[0][1]).toEqual({ clearCustomer: true })
    await waitFor(() => expect(screen.getByText(/已解除客户绑定/)).toBeTruthy())
  })

  it('后端 400 的可读消息在绑定弹窗内如实回显', async () => {
    updateUser.mockRejectedValue(new Error('clearCustomer 与 customerId 不能同时设置；请只传其中一个'))
    await openUserDialog()

    fireEvent.click(screen.getByLabelText('user-customer-7'))
    await waitFor(() => expect(screen.getByLabelText('user-customer-unbind')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('user-customer-unbind'))

    await waitFor(() => expect(screen.getByText(/clearCustomer 与 customerId 不能同时设置/)).toBeTruthy())
    // 弹窗保留，操作员可以改完再提交
    expect(screen.getByRole('dialog')).toBeTruthy()
  })

  it('自己的行解绑按钮禁用并给出提示（后端会拒绝自解绑）', async () => {
    localStorage.setItem('user', JSON.stringify({ username: 'admin', role: 'ADMIN', roles: ['ADMIN'] }))
    await openUserDialog()

    fireEvent.click(screen.getByLabelText('user-customer-2'))
    await waitFor(() => expect(screen.getByLabelText('user-customer-unbind')).toBeTruthy())

    expect(screen.getByLabelText('user-customer-unbind')).toBeDisabled()
    expect(screen.getByText(/后端会拒绝自改客户绑定/)).toBeTruthy()
  })

  it('未绑定客户的用户：解绑按钮禁用（无可解绑项），改绑仍可用', async () => {
    await openUserDialog()

    fireEvent.click(screen.getByLabelText('user-customer-8'))
    await waitFor(() => expect(screen.getByLabelText('user-customer-select')).toBeTruthy())

    expect(screen.getByLabelText('user-customer-unbind')).toBeDisabled()
    expect(screen.getByLabelText('user-customer-submit')).not.toBeDisabled()
    expect(screen.getByText(/当前绑定：未绑定/)).toBeTruthy()
  })

  // ── 2026-12-17 审计 P1：自操作 fail-closed ──
  // 后端 UserAdminService.update 拒绝自改 enabled / customerId（400），此前 UI 只禁了
  // 编辑角色与解绑，停用/启用与保存绑定点了必 400（无意义报错 + 审计噪音）。
  it('自己的行停用/启用按钮禁用并给出可读 tooltip', async () => {
    localStorage.setItem('user', JSON.stringify({ username: 'admin', role: 'ADMIN', roles: ['ADMIN'] }))
    await openUserDialog()

    const toggle = screen.getByLabelText('user-toggle-2')
    expect(toggle).toBeDisabled()
    // Tooltip 的说明文字经 MUI portal 渲染（disabled 按钮 hover 后可见）
    fireEvent.mouseOver(toggle.closest('span') || toggle)
    expect(await screen.findByText('不能停用或启用自己的账号，请由其他管理员操作')).toBeTruthy()
    // 其他人的行不受影响
    expect(screen.getByLabelText('user-toggle-7')).not.toBeDisabled()
  })

  it('自己的行绑定弹窗内「保存绑定」与「解绑」都禁用（fail-closed，不再白吃 400）', async () => {
    localStorage.setItem('user', JSON.stringify({ username: 'admin', role: 'ADMIN', roles: ['ADMIN'] }))
    await openUserDialog()

    // 绑定入口保留（可查看自己当前的绑定），但弹窗内两个写按钮对自己的行都必须禁用
    fireEvent.click(screen.getByLabelText('user-customer-2'))
    await waitFor(() => expect(screen.getByLabelText('user-customer-select')).toBeTruthy())

    expect(screen.getByLabelText('user-customer-submit')).toBeDisabled()
    expect(screen.getByLabelText('user-customer-unbind')).toBeDisabled()
    expect(screen.getByText(/后端会拒绝自改客户绑定/)).toBeTruthy()
  })

  it('非自己的行：停用/启用与绑定入口保持可用（guard 不误伤）', async () => {
    localStorage.setItem('user', JSON.stringify({ username: 'admin', role: 'ADMIN', roles: ['ADMIN'] }))
    updateUser.mockResolvedValue({ id: 7 })
    await openUserDialog()

    expect(screen.getByLabelText('user-toggle-7')).not.toBeDisabled()
    expect(screen.getByLabelText('user-customer-7')).not.toBeDisabled()
    expect(screen.getByLabelText('user-roles-8')).not.toBeDisabled()
  })
})