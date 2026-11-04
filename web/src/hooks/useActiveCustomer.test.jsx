import React from 'react'
import { render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi, beforeEach } from 'vitest'
import { getActiveCustomerId, setActiveCustomerId, ACTIVE_CUSTOMER_EVENT } from '../api/client'

/**
 * 客户上下文 hook：切换器写入 → 已挂载页面即时收到新值；
 * 全部客户视角（空值）与指定客户两种形态。
 */
const { useActiveCustomer } = await import('./useActiveCustomer')

function Probe() {
  const id = useActiveCustomer()
  return <div data-testid="probe">{id || 'ALL'}</div>
}

describe('useActiveCustomer', () => {
  beforeEach(() => {
    window.localStorage.clear()
  })

  it('默认全部客户视角（空）', () => {
    render(<Probe />)
    expect(screen.getByTestId('probe').textContent).toBe('ALL')
  })

  it('切换客户后：已挂载组件即时收到新 id', async () => {
    render(<Probe />)
    expect(screen.getByTestId('probe').textContent).toBe('ALL')
    setActiveCustomerId('7')
    await waitFor(() => expect(screen.getByTestId('probe').textContent).toBe('7'))
    expect(getActiveCustomerId()).toBe('7')
  })

  it('切回全部客户：上下文清除并广播空值', async () => {
    setActiveCustomerId('7')
    render(<Probe />)
    expect(screen.getByTestId('probe').textContent).toBe('7')
    setActiveCustomerId('')
    await waitFor(() => expect(screen.getByTestId('probe').textContent).toBe('ALL'))
  })

  it('localStorage 持久化：刷新后仍保持（hook 初始值读取）', async () => {
    window.localStorage.setItem('activeCustomerId', '9')
    // 重新渲染新实例模拟刷新
    const { unmount } = render(<Probe />)
    expect(screen.getByTestId('probe').textContent).toBe('9')
    unmount()
    // 清理事件副作用标记，避免 lint 误报
    expect(ACTIVE_CUSTOMER_EVENT).toBe('activecustomerchanged')
  })
})
