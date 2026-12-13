import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen } from '@testing-library/react'
import { describe, expect, it, beforeEach, afterEach } from 'vitest'
import Layout from '../components/Layout'

/**
 * 导航角色过滤（R4 / C5 R24）——分区平铺结构下：platform 分区（ADMIN 专属）仅
 * 管理员可见；workspace/operations 分区对所有角色可见。
 *
 * 身份只读角色集合：`role` 单值已降级为展示字段，只有在集合缺失时才兜底。
 */

function setUser(user) {
  window.localStorage.setItem('user', JSON.stringify(user))
  window.localStorage.setItem('token', 'test-token')
}

function renderAt(path, user = { username: 'admin', roles: ['ADMIN'] }) {
  setUser(user)
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Layout mode="light">内容</Layout>
    </MemoryRouter>,
  )
}

beforeEach(() => {
  window.localStorage.clear()
})

afterEach(() => {
  window.localStorage.clear()
})

describe('导航角色过滤（R4）', () => {
  it('ADMIN 集合：平台管理分区可见（含系统设置）', () => {
    renderAt('/', { username: 'admin', role: 'ADMIN', roles: ['ADMIN'] })
    expect(screen.getByTestId('nav-section-platform')).toBeTruthy()
    expect(screen.getAllByText('admin').length).toBeGreaterThan(0)
    expect(screen.getByText('管理员')).toBeTruthy()
  })

  it('USER 集合：平台管理分区不可见，安全作业分区仍在', () => {
    renderAt('/', { username: 'viewer', role: 'USER', roles: ['USER'] })
    expect(screen.queryByTestId('nav-section-platform')).toBeNull()
    expect(screen.getByTestId('nav-section-operations')).toBeTruthy()
    expect(screen.getAllByText('viewer').length).toBeGreaterThan(0)
  })

  it('未知/空角色：按最小权限（平台管理分区不可见）', () => {
    window.localStorage.removeItem('user')
    window.localStorage.removeItem('token')
    renderAt('/', { username: 'guest', role: 'UNKNOWN', roles: ['UNKNOWN'] })
    expect(screen.queryByTestId('nav-section-platform')).toBeNull()
    expect(screen.getByTestId('nav-section-operations')).toBeTruthy()
  })

  it('旧响应只有单值 role=ADMIN：平台管理分区仍可见（降级契约）', () => {
    renderAt('/', { username: 'legacy', role: 'ADMIN' })
    expect(screen.getByTestId('nav-section-platform')).toBeTruthy()
  })
})
