import React from 'react'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import Scan from '../pages/Scan'
import { fetchCurrentUser } from '../api/client'

/**
 * 「发起扫描」按钮的权限可见性（设计 §5.8 的反目标：不显示点了会 403 的按钮）。
 *
 * 只 mock `../api/client`（与既有页面测试一致）：页面 → usePermissions → /auth/me 的
 * 判定链走真代码，因此这里断言的是"回收 scan:create 后入口是否真的消失"，
 * 而不是某个中间层有没有被调用。
 */

vi.mock('../api/client', () => ({
  fetchCurrentUser: vi.fn(),
  submitScan: vi.fn(),
  buildScanRequest: vi.fn(() => ({})),
  checkBackendStatus: vi.fn(() => Promise.resolve({ online: true })),
  uploadFileDirect: vi.fn(),
  createObjectScan: vi.fn(),
  fetchProjects: vi.fn(() => Promise.resolve([])),
  fetchRecentUploads: vi.fn(() => Promise.resolve([])),
}))

vi.mock('../hooks/useActiveCustomer', () => ({ useActiveCustomer: () => null }))

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/scan/create']}>
      <Scan />
    </MemoryRouter>,
  )
}

beforeEach(() => {
  vi.clearAllMocks()
})

afterEach(() => {
  cleanup()
})

describe('新建扫描 · scan:create 入口可见性', () => {
  it('没有 scan:create 时不渲染「开始扫描」，并说明原因', async () => {
    fetchCurrentUser.mockResolvedValue({ permissions: ['finding:review'] })

    renderPage()

    expect(await screen.findByTestId('scan-create-forbidden')).toBeTruthy()
    expect(screen.queryByRole('button', { name: /开始扫描/ })).toBeNull()
  })

  it('有 scan:create 时渲染「开始扫描」且不显示无权限提示', async () => {
    fetchCurrentUser.mockResolvedValue({ permissions: ['scan:create'] })

    renderPage()

    expect(await screen.findByRole('button', { name: /开始扫描/ })).toBeTruthy()
    expect(screen.queryByTestId('scan-create-forbidden')).toBeNull()
  })
})
