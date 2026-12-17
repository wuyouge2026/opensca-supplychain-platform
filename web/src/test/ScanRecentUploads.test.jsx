import React from 'react'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { cleanup, render, screen, fireEvent, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import Scan from '../pages/Scan'
import { fetchCurrentUser, fetchProjects, fetchRecentUploads, uploadFileDirect } from '../api/client'

/**
 * 「选择已上传制品」（方案 A，2026-12-17）：
 * 上传过一次的制品免重复上传，直接再次发起扫描。
 *
 * - 扫描中心上传表单上方有「或选择已上传的制品」折叠区，随当前选中项目拉取列表
 *   （projectId 变化重新拉取；未选项目 = 全局最近上传）。
 * - 选中一项 → 填充 objectKey/sourceObjectName、禁用文件上传区、显示带清除按钮的 chip。
 * - 提交走 createObjectScan（JSON 通道，与直传同一条服务端路径），**不调 uploadFileDirect**。
 * - 清除选中 → 回到全新上传；提交失败（对象已被清理）→ 展示后端消息并清除选中。
 */

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    fetchCurrentUser: vi.fn(),
    submitScan: vi.fn(),
    checkBackendStatus: vi.fn(),
    uploadFileDirect: vi.fn(),
    createObjectScan: vi.fn(),
    fetchProjects: vi.fn(),
    fetchRecentUploads: vi.fn(),
  }
})

vi.mock('../hooks/useActiveCustomer', () => ({ useActiveCustomer: () => null }))

const PROJECTS = [
  { id: 42, name: '供应链平台' },
  { id: 43, name: '移动银行 App' },
]

const RECENT = [
  {
    objectKey: 'uploads/scan_a/app.zip',
    fileName: 'app.zip',
    projectId: 42,
    projectName: '供应链平台',
    lastScanTaskId: 7,
    lastScanStatus: 'COMPLETED',
    uploadedAt: '2026-12-17T03:00:00Z',
  },
  {
    objectKey: 'uploads/scan_b/lib.jar',
    fileName: 'lib.jar',
    projectId: 43,
    projectName: '移动银行 App',
    lastScanTaskId: 9,
    lastScanStatus: 'FAILED',
    uploadedAt: '2026-12-16T09:30:00Z',
  },
]

function renderAt(path = '/scans') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Scan />
    </MemoryRouter>,
  )
}

async function renderAuthorized(path = '/scans') {
  fetchCurrentUser.mockResolvedValue({ permissions: ['scan:create'] })
  renderAt(path)
  await screen.findByRole('button', { name: /开始扫描/ })
}

function expandRecentSection() {
  // 折叠区默认收起：点击展开后才显示选项
  fireEvent.click(screen.getByTestId('recent-uploads-toggle'))
}

beforeEach(() => {
  vi.clearAllMocks()
  fetchProjects.mockResolvedValue(PROJECTS)
  fetchCurrentUser.mockResolvedValue({ permissions: ['scan:create'] })
  uploadFileDirect.mockResolvedValue('fresh-object-key')
  fetchRecentUploads.mockResolvedValue(RECENT)
})

afterEach(() => {
  cleanup()
})

describe('新建扫描 · 选择已上传制品', () => {
  it('渲染「或选择已上传的制品」折叠区并按当前项目拉取列表', async () => {
    await renderAuthorized('/scans/upload?projectId=42')

    expect(screen.getByTestId('recent-uploads-toggle').textContent).toContain('或选择已上传的制品')
    // 深链项目 42：全局拉取在项目列表就绪前发生一次（''），项目就绪后按 '42' 重拉
    await waitFor(() => expect(fetchRecentUploads).toHaveBeenCalledWith({ projectId: '42' }))
    expect(fetchRecentUploads).toHaveBeenCalledWith({ projectId: '' })

    expandRecentSection()
    expect(screen.getByTestId('recent-upload-option-0').textContent).toContain('app.zip')
    expect(screen.getByTestId('recent-upload-option-0').textContent).toContain('COMPLETED')
    expect(screen.getByTestId('recent-upload-option-1').textContent).toContain('lib.jar')
    expect(screen.getByTestId('recent-upload-option-1').textContent).toContain('FAILED')
  })

  it('未选项目时拉全局最近上传（不带 projectId 过滤）', async () => {
    await renderAuthorized('/scans')

    await waitFor(() => expect(fetchRecentUploads).toHaveBeenCalledWith({ projectId: '' }))
  })

  it('选中一项后：文件上传区被禁用并显示「使用已上传制品」chip', async () => {
    await renderAuthorized('/scans')

    expandRecentSection()
    fireEvent.click(screen.getByTestId('recent-upload-option-0'))

    expect(screen.getByTestId('recent-uploads-selected-chip').textContent).toContain('使用已上传制品：app.zip')
    expect(screen.getByTestId('scan-file-dropzone').getAttribute('data-disabled')).toBe('true')
    // 清除按钮存在
    expect(screen.getByTestId('recent-uploads-clear')).toBeTruthy()
  })

  it('选中后提交走 createObjectScan（带 objectKey），不触发 uploadFileDirect', async () => {
    const { createObjectScan } = await import('../api/client')
    createObjectScan.mockResolvedValue({ id: 77 })
    await renderAuthorized('/scans')

    expandRecentSection()
    fireEvent.click(screen.getByTestId('recent-upload-option-0'))
    fireEvent.click(screen.getByRole('button', { name: /开始扫描/ }))

    await waitFor(() => expect(createObjectScan).toHaveBeenCalled())
    const payload = createObjectScan.mock.calls[0][0]
    expect(payload.inputObjectKey).toBe('uploads/scan_a/app.zip')
    expect(payload.sourceObjectName).toBe('app.zip')
    expect(uploadFileDirect).not.toHaveBeenCalled()
    expect(vi.mocked(uploadFileDirect).mock.calls).toHaveLength(0)
  })

  it('清除选中后回到全新上传：chip 消失、上传区恢复、提交重新走直传', async () => {
    await renderAuthorized('/scans')

    expandRecentSection()
    fireEvent.click(screen.getByTestId('recent-upload-option-0'))
    fireEvent.click(screen.getByTestId('recent-uploads-clear'))

    expect(screen.queryByTestId('recent-uploads-selected-chip')).toBeNull()
    expect(screen.getByTestId('scan-file-dropzone').getAttribute('data-disabled')).toBe('false')

    // 附加一个文件并提交：应走全新直传通道
    const input = screen.getByTestId('scan-file-dropzone').querySelector('input[type="file"]')
    fireEvent.change(input, { target: { files: [new File(['zip'], 'fresh.zip')] } })
    const { createObjectScan } = await import('../api/client')
    createObjectScan.mockResolvedValue({ id: 78 })
    fireEvent.click(screen.getByRole('button', { name: /开始扫描/ }))

    await waitFor(() => expect(uploadFileDirect).toHaveBeenCalled())
    expect(createObjectScan.mock.calls[0][0].inputObjectKey).toBe('fresh-object-key')
  })

  it('选中的对象已被清理：提交失败时展示后端消息并清除选中', async () => {
    const { createObjectScan } = await import('../api/client')
    createObjectScan.mockRejectedValue(new Error('所选制品已不存在于对象存储（可能已被清理），请重新上传: uploads/scan_a/app.zip'))
    await renderAuthorized('/scans')

    expandRecentSection()
    fireEvent.click(screen.getByTestId('recent-upload-option-0'))
    fireEvent.click(screen.getByRole('button', { name: /开始扫描/ }))

    const error = await screen.findByTestId('scan-submit-error')
    expect(error.textContent).toContain('所选制品已不存在')
    // 不做静默重试：选中被清掉，用户回到重新上传
    await waitFor(() => expect(screen.queryByTestId('recent-uploads-selected-chip')).toBeNull())
    expect(screen.getByTestId('scan-file-dropzone').getAttribute('data-disabled')).toBe('false')
    expect(createObjectScan).toHaveBeenCalledTimes(1)
  })

  it('列表为空时展示空态提示，不渲染选项', async () => {
    fetchRecentUploads.mockResolvedValue([])
    await renderAuthorized('/scans')

    expandRecentSection()

    expect(screen.getByTestId('recent-uploads-empty')).toBeTruthy()
    expect(screen.queryByTestId('recent-upload-option-0')).toBeNull()
  })
})
