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
 */

function LocationProbe() {
  const location = useLocation()
  return <div data-testid="location-probe">{location.pathname}</div>
}

function renderGate(role, hasCustomer) {
  localStorage.setItem('user', JSON.stringify({ username: 'tester', role }))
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
    renderGate('USER', false)
    expect(screen.getByTestId('gate-page')).toBeTruthy()
    expect(screen.queryByTestId('content')).toBeNull()
    expect(screen.getByTestId('location-probe').textContent).toBe('/select-customer')
  })

  it('未知角色（最小权限）同样拦截', () => {
    renderGate('', false)
    expect(screen.getByTestId('gate-page')).toBeTruthy()
  })

  it('USER 已选客户：放行业务内容', () => {
    renderGate('USER', true)
    expect(screen.getByTestId('content')).toBeTruthy()
  })

  it('ADMIN 未选客户：放行（全租户总览视角）', () => {
    renderGate('ADMIN', false)
    expect(screen.getByTestId('content')).toBeTruthy()
  })
})
