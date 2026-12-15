import React from 'react'
import { render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import ProjectDetail from '../pages/ProjectDetail'
import request from '../sdk/request'
import { fetchProjectRiskScore, fetchProjectRiskScoreHistory } from '../api/score'

// 统一风险评分卡：页面只消费 api/score 的返回，不直接拼 URL；这里锁定
// 「渲染总分/等级/分解」「basis=NONE 空态」「接口失败错误态」三条契约。
vi.mock('../sdk/request', () => ({
  default: { get: vi.fn(), post: vi.fn() },
}))
vi.mock('../api/score', () => ({
  fetchProjectRiskScore: vi.fn(),
  fetchProjectRiskScoreHistory: vi.fn(),
}))

const PROJECT = { id: 7, name: '风险评分测试项目', code: 'risk-score-p', status: 'ACTIVE' }

const WEIGHTS = { technical: 0.6, management: 0.4 }

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/projects/7']}>
      <Routes>
        <Route path="/projects/:projectId" element={<ProjectDetail />} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('项目详情 · 统一风险评分卡', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    request.get.mockResolvedValue({ data: PROJECT })
    // 默认无历史快照；有历史/失败的行为在趋势专属用例里各自 mock
    fetchProjectRiskScoreHistory.mockResolvedValue({ projectId: 7, items: [] })
  })

  it('展示统一总分、等级、依据与技术/管理维度分解', async () => {
    fetchProjectRiskScore.mockResolvedValue({
      projectId: 7,
      score: 43.4,
      level: '中风险',
      basis: 'BOTH',
      weights: WEIGHTS,
      technical: {
        score: 39,
        counts: { critical: 1, high: 1, medium: 1, low: 1 },
        resolved: 2,
        total: 6,
      },
      management: {
        score: 50,
        scoreRate: 50,
        assessmentId: 3,
        conclusion: '不达标',
        computedAt: '2026-12-01T10:00:00Z',
      },
      generatedAt: '2026-12-15T05:00:00Z',
    })

    renderPage()

    expect(await screen.findByText('43.4 / 100')).toBeTruthy()
    expect(screen.getByText('中风险')).toBeTruthy()
    expect(screen.getByText('依据: 技术 + 管理')).toBeTruthy()
    expect(screen.getByText('严重 1')).toBeTruthy()
    expect(screen.getByText('高危 1')).toBeTruthy()
    expect(screen.getByText('中危 1')).toBeTruthy()
    expect(screen.getByText('低危 1')).toBeTruthy()
    expect(screen.getByText('已处置 2 / 共 6')).toBeTruthy()
    expect(screen.getByText('得分率 50%')).toBeTruthy()
    expect(screen.getByText('结论: 不达标')).toBeTruthy()
    expect(screen.getByText('权重：技术 60% / 管理 40%')).toBeTruthy()
    expect(fetchProjectRiskScore).toHaveBeenCalledWith('7')
  })

  it('仅有技术维度时展示依据且管理维度提示暂无', async () => {
    fetchProjectRiskScore.mockResolvedValue({
      projectId: 7,
      score: 35.0,
      level: '中低风险',
      basis: 'TECHNICAL_ONLY',
      weights: WEIGHTS,
      technical: {
        score: 35,
        counts: { critical: 1, high: 1, medium: 0, low: 0 },
        resolved: 0,
        total: 2,
      },
      management: null,
      generatedAt: '2026-12-15T05:00:00Z',
    })

    renderPage()

    expect(await screen.findByText('35 / 100')).toBeTruthy()
    expect(screen.getByText('依据: 仅技术维度')).toBeTruthy()
    expect(screen.getByText('暂无管理评估')).toBeTruthy()
  })

  it('basis=NONE 且无分数时展示暂无评估数据', async () => {
    fetchProjectRiskScore.mockResolvedValue({
      projectId: 7,
      score: null,
      level: null,
      basis: 'NONE',
      weights: WEIGHTS,
      technical: {
        score: 0,
        counts: { critical: 0, high: 0, medium: 0, low: 0 },
        resolved: 0,
        total: 0,
      },
      management: null,
      generatedAt: '2026-12-15T05:00:00Z',
    })

    renderPage()

    expect(await screen.findByText('暂无评估数据')).toBeTruthy()
    expect(screen.queryByText(/\/ 100/)).toBeNull()
  })

  it('评分接口失败时在评分卡中展示可读错误且不破坏项目页', async () => {
    fetchProjectRiskScore.mockRejectedValue(new Error('风险评分加载失败'))

    renderPage()

    expect(await screen.findByText('风险评分加载失败')).toBeTruthy()
    // 项目头部仍正常渲染，错误不升级为整页空白
    expect(screen.getByText('风险评分测试项目')).toBeTruthy()
    expect(screen.queryByText('暂无评估数据')).toBeNull()
  })
})
