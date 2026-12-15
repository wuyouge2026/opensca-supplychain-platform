import React from 'react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import ReviewCenter from '../pages/ReviewCenter'
import request from '../sdk/request'

/**
 * 复核列表的跳转契约（2026-12-15）。
 *
 * ReviewDetail（/reviews/:reviewId）是整个系统里唯一能「发起复测」的页面，
 * 但此前没有任何入口链到它：列表行与「查看」都跳 /risks/:id，等于复测功能不可达。
 * 这里固定两条链接：复核详情（/reviews/:id）与原有风险详情（/risks/:id）。
 */
vi.mock('../sdk/request', () => ({
  default: { get: vi.fn(), post: vi.fn() },
}))

const FINDING = {
  id: 7,
  title: 'lodash 原型污染漏洞',
  severity: 'high',
  status: 'CONFIRMED',
  componentName: 'lodash',
  componentVersion: '4.17.20',
  createdAt: '2026-12-01T10:00:00Z',
}

function LocationProbe() {
  return <div data-testid="loc">{useLocation().pathname}</div>
}

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/reviews']}>
      <Routes>
        <Route path="/reviews" element={<ReviewCenter />} />
        <Route path="/reviews/:reviewId" element={<div>review-detail</div>} />
        <Route path="/risks/:riskId" element={<div>risk-detail</div>} />
      </Routes>
      <LocationProbe />
    </MemoryRouter>,
  )
}

describe('复核列表 · 详情入口', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    request.get.mockResolvedValue({ data: [FINDING] })
  })

  it('复核行可进入 /reviews/:reviewId（复测入口不再不可达）', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText(FINDING.title)).toBeTruthy())

    fireEvent.click(screen.getByRole('button', { name: '复核详情' }))

    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/reviews/7'))
    expect(screen.getByText('review-detail')).toBeTruthy()
  })

  it('保留原有「风险详情」入口（/risks/:id）', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText(FINDING.title)).toBeTruthy())

    fireEvent.click(screen.getByRole('button', { name: '查看' }))

    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/risks/7'))
    expect(screen.getByText('risk-detail')).toBeTruthy()
  })
})
