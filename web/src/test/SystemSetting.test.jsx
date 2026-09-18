import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import SystemSetting from '../pages/SystemSetting'
import { getSystemSettings, updateSystemSettings, listUsers, createUser, updateUser } from '../api/client'

vi.mock('../api/client', () => ({
  getSystemSettings: vi.fn(),
  updateSystemSettings: vi.fn(),
  listUsers: vi.fn(),
  createUser: vi.fn(),
  updateUser: vi.fn(),
}))

// 系统设置页原来是写死的假数据（假用户、假密钥、点不动的按钮）。
// 这里锁定：配置来自服务端、只提交白名单键、用户列表真实、不能改自己由服务端拦住时如实回显。

const SETTINGS = { token_hours: 24, audit_log_enabled: true, jwtSecretConfigured: true }
const USERS = [
  { id: 2, username: 'admin', displayName: 'Administrator', role: 'ADMIN', enabled: true, createdAt: '2026-09-17T02:28:10Z' },
  { id: 7, username: 'smoke', displayName: '冒烟用户', role: 'USER', enabled: false, createdAt: '2026-09-18T03:00:29Z' },
]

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
    getSystemSettings.mockResolvedValue(SETTINGS)
    listUsers.mockResolvedValue(USERS)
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
    fireEvent.click(screen.getByLabelText('user-create-submit'))

    await waitFor(() => expect(createUser).toHaveBeenCalledTimes(1))
    expect(createUser.mock.calls[0][0]).toEqual({ username: 'newbie', password: 'password123', displayName: '', role: 'USER' })
    // 打开弹窗会刷新一次 + 创建成功后再刷新一次（加上首次加载共 3 次）
    await waitFor(() => expect(listUsers).toHaveBeenCalledTimes(3))
    expect(screen.getByText(/用户「newbie」已创建/)).toBeTruthy()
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
})