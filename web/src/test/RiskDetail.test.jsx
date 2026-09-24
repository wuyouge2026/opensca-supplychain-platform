import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import RiskDetail from '../pages/RiskDetail'
import request from '../sdk/request'

// 为什么要单测这两个按钮：它们是风险处置的第一入口，却曾因为调用了**未定义的处理函数**
// （`handleSubmit`，而真正可用的是 `handleReview`）而点击无任何反应——请求都不会发出。
// 下面两条契约断言就是钉住这件事：点下去必须真的提交到 `/findings/{id}/review`。
vi.mock('../sdk/request', () => ({
  default: { get: vi.fn(), post: vi.fn() },
}))

vi.mock('../api/client', () => ({
  createRemediationDraft: vi.fn(),
  getRemediationStatus: vi.fn(() => Promise.resolve({ available: false, checked: true })),
  updateFindingVex: vi.fn(),
}))

vi.mock('../components/AiSuggestionBadge', () => ({ default: () => null }))

const LONG_TITLE = '[OSV-Scanner] nanoid (Nano ID) before 5.1.6 contains an infinite loop in the customAlphabet and customRandom functions. When these functions are configured with a size of 0, the internal generation loop never terminates.'

const FINDING = {
  id: 555,
  title: LONG_TITLE,
  severity: 'high',
  componentName: 'nanoid',
  componentVersion: '3.3.12',
  status: 'OPEN',
  scanTaskId: 38,
  createdAt: '2026-09-21T10:43:00Z',
  rawJson: {},
}

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/risks/555']}>
      <Routes>
        <Route path="/risks/:riskId" element={<RiskDetail />} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('风险详情 · 快捷处置按钮', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    request.get.mockResolvedValue({ data: FINDING })
    request.post.mockResolvedValue({ data: { ...FINDING, status: 'CONFIRMED' } })
  })

  it('点「确认漏洞」真的提交复核（status=CONFIRMED）', async () => {
    renderPage()
    fireEvent.click(await screen.findByLabelText('confirm-finding'))

    await waitFor(() => expect(request.post).toHaveBeenCalledTimes(1))
    const [url, body] = request.post.mock.calls[0]
    expect(url).toBe('/findings/555/review')
    expect(body.status).toBe('CONFIRMED')
  })

  it('点「标记误报」真的提交复核（status=FALSE_POSITIVE）', async () => {
    renderPage()
    fireEvent.click(await screen.findByLabelText('mark-false-positive'))

    await waitFor(() => expect(request.post).toHaveBeenCalledTimes(1))
    const [url, body] = request.post.mock.calls[0]
    expect(url).toBe('/findings/555/review')
    expect(body.status).toBe('FALSE_POSITIVE')
  })

  it('超长标题下两个快捷按钮仍然渲染出来', async () => {
    renderPage()
    expect(await screen.findByLabelText('confirm-finding')).toBeTruthy()
    expect(screen.getByLabelText('mark-false-positive')).toBeTruthy()
  })
})
