import React from 'react'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import ScanCenter from '../pages/ScanCenter'

/**
 * 扫描中心（2026-12-14 合并；2026-12-15 移除批量扫描）。
 *
 * 单项目扫描 / 扫描历史原先是并列导航项，实际是同一件事的两种形态。
 * 合并后用 Tab 切换，且 **URL 决定 Tab**：老书签、深链、刷新都要落到正确的视图。
 * 批量扫描页是纯前端伪造结果（setTimeout + Math.random），已整体删除，
 * 老链接 /scans/batch 由注册表重定向到 /scans（见 routes.registry.test.jsx）。
 */

// 三个子页面都会发请求；这里只要它们能渲染，故统一 mock 掉 api 层
vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  const stub = () => vi.fn().mockResolvedValue({ items: [], total: 0 })
  return {
    ...actual,
    listScans: stub(),
    listScanTasks: stub(),
    listProjects: stub(),
    getScanCapabilities: vi.fn().mockResolvedValue({ engines: [] }),
    getCustomerScope: vi.fn().mockResolvedValue({ all: true }),
  }
})

function LocationProbe() {
  const location = useLocation()
  return <div data-testid="loc">{location.pathname}</div>
}

function renderAt(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <ScanCenter />
      <LocationProbe />
    </MemoryRouter>,
  )
}

describe('扫描中心 · 形态合并为页内 Tab', () => {
  it('/scans 默认是单项目扫描', async () => {
    renderAt('/scans')
    await waitFor(() => expect(screen.getByText('单项目扫描')).toBeTruthy())
    expect(screen.getByText('扫描历史')).toBeTruthy()   // Tab 标签
    // 默认渲染的是单项目扫描表单
    await waitFor(() => expect(screen.getAllByText('新建扫描').length).toBeGreaterThanOrEqual(1))
  })

  it('批量扫描（假页面）已移除：只剩单项目扫描与扫描历史两个 Tab', async () => {
    renderAt('/scans')
    await waitFor(() => expect(screen.getByRole('tab', { name: '单项目扫描' })).toBeTruthy())

    expect(screen.queryByRole('tab', { name: '批量扫描' })).toBeNull()
    expect(screen.queryByText('批量扫描')).toBeNull()
    expect(screen.getAllByRole('tab')).toHaveLength(2)
  })

  it('点「扫描历史」Tab：URL 变成 /scans/history 并渲染历史视图', async () => {
    renderAt('/scans')
    fireEvent.click(screen.getByRole('tab', { name: '扫描历史' }))
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/scans/history'))
    await waitFor(() => expect(screen.getAllByText('扫描历史').length).toBeGreaterThanOrEqual(2))
  })

  it('深链 /scans/history 直接落到历史 Tab（刷新/书签不丢）', async () => {
    renderAt('/scans/history')
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/scans/history'))
    // 选中态在「扫描历史」上
    const tab = screen.getByRole('tab', { name: '扫描历史' })
    expect(tab.getAttribute('aria-selected')).toBe('true')
  })

  it('未知路径兜底到第一个 Tab，不渲染空白页', async () => {
    renderAt('/scan')
    await waitFor(() => {
      const tab = screen.getByRole('tab', { name: '单项目扫描' })
      expect(tab.getAttribute('aria-selected')).toBe('true')
    })
  })
})
