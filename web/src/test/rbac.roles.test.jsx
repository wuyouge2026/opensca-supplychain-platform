import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { isAdminOf, rolesOf } from '../access/identity'
import { usePermissions } from '../hooks/usePermissions'
import Layout from '../components/Layout'

/**
 * C5 / R24：管理身份从「单值 role」迁到「角色集合 roles」。
 *
 * 这里锁死三条契约：
 * 1. `isAdmin` 只由集合推出（`roles.includes('ADMIN')`），集合就是事实源——
 *    `role: 'ADMIN'` + `roles: ['USER']` 必须判成**非**管理员；
 * 2. 集合缺失时才回退单值 `role`（旧后端响应 / 旧令牌 / 只 stub role 的测试）；
 * 3. `has()` 仍然 fail-closed：权限加载中一律 false，即使缓存里写着 ADMIN。
 *
 * `roles` 在 `[]` 与缺失之间不是同一件事：空数组是「后端明确说这个人没有角色」，
 * 此时回退单值会把「无角色」误判成管理员，因此不回退。
 *
 * 双角色用户（USER+ADMIN）是本轮迁移真正的能力点：迁移前 `role` 单字段只能说一个角色，
 * 现在集合里有 ADMIN 就进管理菜单。
 */

// 只把 /auth/me 换成可控替身，其它 api/client 导出保持真实（与 Layout.nav.test 的装配一致）。
const me = vi.hoisted(() => ({ value: null, gate: null }))

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    // gate 是函数时现场调用（拒绝要延迟到调用点，否则是过早创建的未处理拒绝）
    fetchCurrentUser: () =>
      (typeof me.gate === 'function' ? me.gate() : (me.gate || Promise.resolve(me.value))),
  }
})

function Probe() {
  const { roles, isAdmin, loading, has } = usePermissions()
  return (
    <span data-testid="probe">
      {String(loading)}|{roles.join(',')}|{String(isAdmin)}|{String(has('finding:review'))}
    </span>
  )
}

function renderLayout() {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <Layout mode="light">内容</Layout>
    </MemoryRouter>,
  )
}

function setStoredUser(user) {
  window.localStorage.setItem('user', JSON.stringify(user))
}

function clearMe() {
  me.value = null
  me.gate = null
}

beforeEach(() => {
  window.localStorage.clear()
  clearMe()
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

afterEach(() => {
  vi.restoreAllMocks()
  clearMe()
  window.localStorage.clear()
})

describe('rolesOf / isAdminOf（纯函数 · 集合是事实源）', () => {
  it('缺失或非法身份一律判成「无角色」', () => {
    for (const identity of [undefined, null, {}, 0, 'ADMIN', []]) {
      expect(rolesOf(identity)).toEqual([])
      expect(isAdminOf(identity)).toBe(false)
    }
  })

  it('只有单值 role 时回退（旧后端响应/旧令牌）', () => {
    expect(rolesOf({ role: 'ADMIN' })).toEqual(['ADMIN'])
    expect(rolesOf({ role: 'admin' })).toEqual(['ADMIN'])
    expect(isAdminOf({ role: 'ADMIN' })).toBe(true)
    expect(isAdminOf({ role: 'USER' })).toBe(false)
  })

  it('有 roles 时以集合为准，单值 role 不再参与判定', () => {
    expect(rolesOf({ role: 'ADMIN', roles: ['USER'] })).toEqual(['USER'])
    expect(isAdminOf({ role: 'ADMIN', roles: ['USER'] })).toBe(false)
    expect(isAdminOf({ role: 'USER', roles: ['USER', 'ADMIN'] })).toBe(true)
  })

  it('空集合不回退单值 role（「无角色」不等于「旧响应」）', () => {
    expect(rolesOf({ role: 'ADMIN', roles: [] })).toEqual([])
    expect(isAdminOf({ role: 'ADMIN', roles: [] })).toBe(false)
  })

  it('集合去重、去空白、大小写不敏感', () => {
    expect(rolesOf({ roles: [' admin ', 'ADMIN', 'user', ''] })).toEqual(['ADMIN', 'USER'])
  })

  it('roles 不是数组时按缺失处理（脏数据不抛错）', () => {
    expect(rolesOf({ role: 'USER', roles: 'ADMIN' })).toEqual(['USER'])
    expect(rolesOf({ role: 'USER', roles: { 0: 'ADMIN' } })).toEqual(['USER'])
  })
})

describe('usePermissions · roles / isAdmin', () => {
  it('只有 USER 角色：isAdmin 为 false', async () => {
    me.value = { username: 'u', role: 'USER', roles: ['USER'], permissions: [] }
    render(<Probe />)
    expect(await screen.findByText('false|USER|false|false')).toBeTruthy()
  })

  it('双角色 USER+ADMIN：isAdmin 为 true（迁移新增的能力）', async () => {
    me.value = { username: 'a', role: 'ADMIN', roles: ['USER', 'ADMIN'], permissions: [] }
    render(<Probe />)
    expect(await screen.findByText('false|USER,ADMIN|true|false')).toBeTruthy()
  })

  it('旧后端只回单值 role：回退后仍是管理员', async () => {
    me.value = { username: 'legacy', role: 'ADMIN', permissions: [] }
    render(<Probe />)
    expect(await screen.findByText('false|ADMIN|true|false')).toBeTruthy()
  })

  it('集合里没有 ADMIN 时，单值 role=ADMIN 不得放行（不许裸判 role）', async () => {
    me.value = { role: 'ADMIN', roles: ['USER'], permissions: [] }
    render(<Probe />)
    expect(await screen.findByText('false|USER|false|false')).toBeTruthy()
  })

  it('权限加载中：has() 一律 false，即使缓存身份是 ADMIN', () => {
    setStoredUser({ username: 'a', role: 'ADMIN', roles: ['ADMIN'] })
    me.gate = new Promise(() => {})
    render(<Probe />)
    // 身份来自登录时写入的会话缓存，可同步判定；权限必须等 /me，加载中一律拒绝动作
    expect(screen.getByTestId('probe').textContent).toBe('true|ADMIN|true|false')
  })

  it('/me 失败：动作权限为空，身份保留缓存（不因网络抖动把管理员踢出管理菜单）', async () => {
    setStoredUser({ username: 'a', role: 'ADMIN', roles: ['ADMIN'] })
    me.gate = () => Promise.reject(new Error('offline'))
    render(<Probe />)
    expect(await screen.findByText('false|ADMIN|true|false')).toBeTruthy()
  })

  it('/me 成功时以服务端集合为准（覆盖缓存）', async () => {
    setStoredUser({ username: 'a', role: 'ADMIN', roles: ['ADMIN'] })
    me.value = { username: 'a', role: 'USER', roles: ['USER'], permissions: ['finding:review'] }
    render(<Probe />)
    expect(await screen.findByText('false|USER|false|true')).toBeTruthy()
  })
})

describe('Layout · 平台管理入口只由角色集合决定', () => {
  it('仅 USER 角色：无平台管理入口', () => {
    setStoredUser({ username: 'u', role: 'USER', roles: ['USER'] })
    renderLayout()
    expect(screen.queryByTestId('nav-section-platform')).toBeNull()
    expect(screen.queryByText('角色权限')).toBeNull()
  })

  it('双角色 USER+ADMIN：平台管理入口可见', () => {
    setStoredUser({ username: 'a', role: 'ADMIN', roles: ['USER', 'ADMIN'] })
    renderLayout()
    expect(screen.getByTestId('nav-section-platform')).toBeTruthy()
    expect(screen.getByText('角色权限')).toBeTruthy()
    expect(screen.getByText('管理员')).toBeTruthy()
  })

  it('旧响应只有单值 role=ADMIN：平台管理入口仍然可见（降级契约）', () => {
    setStoredUser({ username: 'legacy', role: 'ADMIN' })
    renderLayout()
    expect(screen.getByTestId('nav-section-platform')).toBeTruthy()
  })

  it('单值 role=ADMIN 但集合只有 USER：不得出现管理入口', () => {
    setStoredUser({ username: 'conflict', role: 'ADMIN', roles: ['USER'] })
    renderLayout()
    expect(screen.queryByTestId('nav-section-platform')).toBeNull()
    expect(screen.queryByText('管理员')).toBeNull()
  })

  it('会话缓存只有集合、没有单值 role 时同样能判定', () => {
    setStoredUser({ username: 'a', roles: ['USER', 'ADMIN'] })
    renderLayout()
    expect(screen.getByTestId('nav-section-platform')).toBeTruthy()
  })
})
