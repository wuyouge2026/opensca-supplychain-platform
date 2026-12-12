import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen } from '@testing-library/react'
import { describe, expect, it, beforeEach, afterEach } from 'vitest'
import Layout from '../components/Layout'

/**
 * 导航角色过滤（R4）——分区平铺结构下：platform 分区（ADMIN 专属）仅
 * 管理员可见；workspace/operations 分区对所有角色可见。
 */

function setUser(role, name) {
  window.localStorage.setItem('user', JSON.stringify({ role, username: name }))
  window.localStorage.setItem('token', 'test-token')
}

function renderAt(path, role = 'ADMIN', name = 'admin') {
  setUser(role, name)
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
  it('ADMIN：平台管理分区可见（含系统设置）', () => {
    renderAt('/', 'ADMIN', 'admin')
    expect(screen.getByTestId('nav-section-platform')).toBeTruthy()
    expect(screen.getAllByText('admin').length).toBeGreaterThan(0)
    expect(screen.getByText('管理员')).toBeTruthy()
  })

  it('USER：平台管理分区不可见，安全作业分区仍在', () => {
    renderAt('/', 'USER', 'viewer')
    expect(screen.queryByTestId('nav-section-platform')).toBeNull()
    expect(screen.getByTestId('nav-section-operations')).toBeTruthy()
    expect(screen.getAllByText('viewer').length).toBeGreaterThan(0)
  })

  it('未知/空角色：按最小权限（平台管理分区不可见）', () => {
    window.localStorage.removeItem('user')
    window.localStorage.removeItem('token')
    renderAt('/', 'UNKNOWN', 'guest')
    expect(screen.queryByTestId('nav-section-platform')).toBeNull()
    expect(screen.getByTestId('nav-section-operations')).toBeTruthy()
  })
})
