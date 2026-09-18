import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import History, { STATUS_META, matchStatusFilter, canCancel } from '../pages/History'
import { fetchScanTasks, cancelScan } from '../api/client'

vi.mock('../api/client', () => ({
  fetchScanTasks: vi.fn(),
  cancelScan: vi.fn(),
}))

// 扫描历史页原本是写死 10 条 mock 记录、删除只改本地数组、且没接路由的假页面。
// 现在锁定：任务来自服务端、项目名搜索、状态筛选、取消未结束任务、失败可读回显。

const TASKS = [
  {
    id: 10, businessTaskId: 'scan_aaa', projectName: 'ft-01-React前端供应链', sourceObjectName: 'ft-01-source.zip',
    status: 'COMPLETED', progress: 100, summary: { total_findings: 76, total_components: 0 }, createdAt: '2026-09-18T03:55:00Z',
  },
  {
    id: 11, businessTaskId: 'scan_bbb', projectName: 'ft-02-Spring微服务', sourceObjectName: 'ft-02.zip',
    status: 'RUNNING', progress: 50, summary: {}, createdAt: '2026-09-18T04:00:00Z',
  },
]

function renderPage() {
  return render(
    <MemoryRouter>
      <History />
    </MemoryRouter>,
  )
}

describe('扫描历史 · 真实任务列表', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchScanTasks.mockResolvedValue(TASKS)
  })

  it('matchStatusFilter_进行中覆盖未结束状态', () => {
    expect(matchStatusFilter('RUNNING', 'all')).toBe(true)
    expect(matchStatusFilter('QUEUED', 'RUNNING')).toBe(true)
    expect(matchStatusFilter('CREATED', 'RUNNING')).toBe(true)
    expect(matchStatusFilter('COMPLETED', 'RUNNING')).toBe(false)
    expect(matchStatusFilter('FAILED', 'FAILED')).toBe(true)
  })

  it('canCancel_只有未结束任务可取消', () => {
    expect(canCancel('RUNNING')).toBe(true)
    expect(canCancel('QUEUED')).toBe(true)
    expect(canCancel('COMPLETED')).toBe(false)
    expect(canCancel('CANCELLED')).toBe(false)
  })

  it('任务来自服务端并展示状态、进度、发现数', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByText('ft-01-React前端供应链')).toBeTruthy())
    expect(screen.getByText('#10')).toBeTruthy()
    expect(screen.getAllByText(STATUS_META.COMPLETED.label).length).toBeGreaterThan(0)
    expect(screen.getByText('76')).toBeTruthy()
    expect(screen.getByText(/共 2 条任务/)).toBeTruthy()
  })

  it('按项目名搜索过滤', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('#10')).toBeTruthy())

    fireEvent.change(screen.getByLabelText('scan-history-search'), { target: { value: 'ft-02' } })

    await waitFor(() => expect(screen.queryByText('#10')).toBeNull())
    expect(screen.getByText('#11')).toBeTruthy()
  })

  it('按状态筛选：进行中只留未结束任务', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('#10')).toBeTruthy())

    fireEvent.click(screen.getByText('进行中'))

    await waitFor(() => expect(screen.queryByText('#10')).toBeNull())
    expect(screen.getByText('#11')).toBeTruthy()
  })

  it('取消未结束任务需二次确认，确认后调用接口并刷新', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true)
    cancelScan.mockResolvedValue({ id: 11, status: 'CANCELLED' })
    renderPage()
    await waitFor(() => expect(screen.getByText('#11')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('scan-task-cancel-11'))

    await waitFor(() => expect(cancelScan).toHaveBeenCalledWith(11))
    await waitFor(() => expect(screen.getByText(/任务 #11 已取消/)).toBeTruthy())
    expect(fetchScanTasks).toHaveBeenCalledTimes(2)
    confirmSpy.mockRestore()
  })

  it('已完成任务不提供取消入口', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('#10')).toBeTruthy())

    expect(screen.queryByLabelText('scan-task-cancel-10')).toBeNull()
    expect(screen.getByLabelText('scan-task-detail-10')).toBeTruthy()
  })

  it('取消失败时展示可读错误', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true)
    cancelScan.mockRejectedValue(new Error('任务状态不允许取消: COMPLETED'))
    renderPage()
    await waitFor(() => expect(screen.getByText('#11')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('scan-task-cancel-11'))

    await waitFor(() => expect(screen.getByText(/任务状态不允许取消/)).toBeTruthy())
    confirmSpy.mockRestore()
  })

  it('列表加载失败时展示可读错误', async () => {
    fetchScanTasks.mockRejectedValue(new Error('扫描任务加载失败'))

    renderPage()

    await waitFor(() => expect(screen.getByText('扫描任务加载失败')).toBeTruthy())
  })
})