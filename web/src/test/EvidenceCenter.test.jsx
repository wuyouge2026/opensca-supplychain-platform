import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import EvidenceCenter from '../pages/EvidenceCenter'
import { fetchEvidenceSummary, downloadWithAuth } from '../api/client'

vi.mock('../api/client', () => ({
  fetchEvidenceSummary: vi.fn(),
  downloadWithAuth: vi.fn(),
  // 真实实现只是拼 URL，这里保留等价实现便于断言
  getProjectEvidenceExportUrl: (id) => `/api/projects/${id}/evidence/export`,
}))

// 证据中心原来是 4 条写死的 mock 记录 + 点不动的「导出证据包」。
// 这里锁定：清单来自服务端汇总、导出走带鉴权的下载、失败时可读回显。

const SUMMARY = [
  { projectId: 1, projectName: 'seed-project-t1', reportCount: 8, sbomCount: 1, latestAt: '2026-09-17T03:01:40Z' },
  { projectId: 29, projectName: 'smoke-新建项目', reportCount: 0, sbomCount: 1, latestAt: '2026-09-18T02:35:45Z' },
]

function renderPage() {
  return render(
    <MemoryRouter>
      <EvidenceCenter />
    </MemoryRouter>,
  )
}

describe('证据中心 · 导出证据包', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchEvidenceSummary.mockResolvedValue(SUMMARY)
  })

  it('按项目展示报告与 SBOM 汇总，并给出合计', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByText('seed-project-t1')).toBeTruthy())
    expect(screen.getByText('smoke-新建项目')).toBeTruthy()
    // 合计：8 份报告、2 份 SBOM、2 个项目
    expect(screen.getByText(/8 份报告、2 份 SBOM，分布在 2 个项目下/)).toBeTruthy()
  })

  it('无证据时给出引导而不是空白', async () => {
    fetchEvidenceSummary.mockResolvedValue([])

    renderPage()

    await waitFor(() => expect(screen.getByText(/还没有可导出的证据/)).toBeTruthy())
    expect(screen.getByLabelText('evidence-export-open')).toBeDisabled()
  })

  it('顶部「导出证据包」按所选项目导出', async () => {
    downloadWithAuth.mockResolvedValue(undefined)
    renderPage()
    await waitFor(() => expect(screen.getByText('seed-project-t1')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('evidence-export-open'))
    await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('evidence-export-submit'))

    await waitFor(() => expect(downloadWithAuth).toHaveBeenCalledTimes(1))
    expect(downloadWithAuth.mock.calls[0][0]).toBe('/api/projects/1/evidence/export')
    expect(downloadWithAuth.mock.calls[0][1]).toMatch(/^opensca-evidence-1-\d{8}\.zip$/)
    await waitFor(() => expect(screen.getByText(/已导出「seed-project-t1」的证据包/)).toBeTruthy())
  })

  it('行内导出按钮对应各自项目', async () => {
    downloadWithAuth.mockResolvedValue(undefined)
    renderPage()
    await waitFor(() => expect(screen.getByText('smoke-新建项目')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('evidence-export-row-29'))

    await waitFor(() => expect(downloadWithAuth).toHaveBeenCalledTimes(1))
    expect(downloadWithAuth.mock.calls[0][0]).toBe('/api/projects/29/evidence/export')
  })

  it('导出失败时展示可读错误', async () => {
    downloadWithAuth.mockRejectedValue(new Error('下载失败: HTTP 404'))
    renderPage()
    await waitFor(() => expect(screen.getByText('seed-project-t1')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('evidence-export-row-1'))

    await waitFor(() => expect(screen.getByText(/下载失败: HTTP 404/)).toBeTruthy())
  })

  it('清单加载失败时展示可读错误', async () => {
    fetchEvidenceSummary.mockRejectedValue(new Error('证据清单加载失败'))

    renderPage()

    await waitFor(() => expect(screen.getByText('证据清单加载失败')).toBeTruthy())
  })
})
