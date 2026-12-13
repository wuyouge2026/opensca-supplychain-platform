import React from 'react'
import { MemoryRouter, Routes, Route, useLocation } from 'react-router-dom'
import { render, screen } from '@testing-library/react'
import { describe, expect, it, beforeEach } from 'vitest'
import CustomerGate from './CustomerGate'

/**
 * 多客户隔离强制门（角色分支契约）：
 * - USER/未知角色：无 activeCustomerId → 重定向 /select-customer；
 * - USER：已选客户 → 放行；
 * - ADMIN：无 activeCustomerId 也放行（全租户总览）。
 *
 * C5 / R24：身份只读角色集合。`roles: ['USER']` + `role: 'ADMIN'` 必须按 USER 处理——
 * 单值 role 已降级为展示字段，任何回落到它的判定都会让「角色被回收的人」继续绕过客户门。
 */

function LocationProbe() {
  const location = useLocation()
  return <div data-testid="location-probe">{location.pathname}</div>
}

function renderGate(user, hasCustomer) {
  if (user) localStorage.setItem('user', JSON.stringify(user))
  if (hasCustomer) localStorage.setItem('activeCustomerId', '7')
  return render(
    <MemoryRouter initialEntries={['/']}>
      <Routes>
        <Route path="/" element={<CustomerGate><div data-testid="content">业务内容</div></CustomerGate>} />
        <Route path="/select-customer" element={<div data-testid="gate-page">选择客户门页</div>} />
      </Routes>
      <LocationProbe />
    </MemoryRouter>,
  )
}

beforeEach(() => {
  window.localStorage.clear()
})

describe('CustomerGate · 角色分支', () => {
  it('USER 未选客户：拦截到 /select-customer，业务内容不渲染', () => {
    renderGate({ username: 'tester', role: 'USER', roles: ['USER'] }, false)
    expect(screen.getByTestId('gate-page')).toBeTruthy()
    expect(screen.queryByTestId('content')).toBeNull()
    expect(screen.getByTestId('location-probe').textContent).toBe('/select-customer')
  })

  it('未知角色（无会话缓存）：同样拦截', () => {
    renderGate(null, false)
    expect(screen.getByTestId('gate-page')).toBeTruthy()
  })

  it('USER 已选客户：放行业务内容', () => {
    renderGate({ username: 'tester', role: 'USER', roles: ['USER'] }, true)
    expect(screen.getByTestId('content')).toBeTruthy()
  })

  it('旧后端响应只有单值 role=ADMIN：放行（降级契约）', () => {
    renderGate({ username: 'admin', role: 'ADMIN' }, false)
    expect(screen.getByTestId('content')).toBeTruthy()
  })

  it('双角色 USER+ADMIN 未选客户：放行（迁移新增的能力）', () => {
    // 只有集合、没有单值 role：迁移后前端不该再依赖主角色字段
    renderGate({ username: 'admin', roles: ['USER', 'ADMIN'] }, false)
    expect(screen.getByTestId('content')).toBeTruthy()
  })

  it('集合只有 USER、单值 role=ADMIN：仍拦截（不裸判 role）', () => {
    renderGate({ username: 'demoted', role: 'ADMIN', roles: ['USER'] }, false)
    expect(screen.getByTestId('gate-page')).toBeTruthy()
    expect(screen.queryByTestId('content')).toBeNull()
  })
})
