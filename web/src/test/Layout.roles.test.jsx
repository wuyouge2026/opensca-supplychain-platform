import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen } from '@testing-library/react'
import { describe, expect, it, beforeEach } from 'vitest'
import Layout from '../components/Layout'

/**
 * R4 角色权限过滤：
 * - 系统组（AI 配置/审计中心/系统设置）仅 ADMIN 可见；
 * - 客户中心组对全部角色可见；
 * - 用户区显示真实身份。
 */

function setUser(role, username = 'tester') {
  localStorage.setItem('user', JSON.stringify({ username, role }))
}

function renderAt(path = '/') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Layout mode="light">内容</Layout>
    </MemoryRouter>,
  )
}

beforeEach(() => {
  localStorage.clear()
})

describe('导航角色过滤（R4）', () => {
  it('ADMIN：系统组可见（含系统设置）', () => {
    setUser('ADMIN', 'admin')
    renderAt('/')
    // 组标题存在即可（组内项需展开，组标题本身始终渲染）
    expect(screen.getByTestId('nav-group-系统')).toBeTruthy()
    expect(screen.getAllByText('admin').length).toBeGreaterThan(0)
    expect(screen.getByText('管理员')).toBeTruthy()
  })

  it('USER：系统组不可见，资源与配置组仍在', () => {
    setUser('USER', 'viewer')
    renderAt('/')
    expect(screen.queryByTestId('nav-group-系统')).toBeNull()
    expect(screen.getByTestId('nav-group-客户与项目')).toBeTruthy()
    expect(screen.getAllByText('viewer').length).toBeGreaterThan(0)
  })

  it('未知/空角色：按最小权限（系统组不可见）', () => {
    renderAt('/')
    expect(screen.queryByTestId('nav-group-系统')).toBeNull()
    expect(screen.getByTestId('nav-group-客户与项目')).toBeTruthy()
  })
})
