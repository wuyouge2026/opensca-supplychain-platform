import React from 'react'
import { render, screen, waitFor, fireEvent, act } from '@testing-library/react'
import { MemoryRouter, Routes, Route, useLocation } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import ComplianceCenter, { latestCompletedScanId } from '../pages/ComplianceCenter'
import {
  fetchComplianceBaselines,
  fetchComplianceControls,
  checkCompliance,
  fetchScanTasks,
} from '../api/client'

vi.mock('../api/client', () => ({
  fetchComplianceBaselines: vi.fn(),
  fetchComplianceControls: vi.fn(),
  checkCompliance: vi.fn(),
  fetchScanTasks: vi.fn(),
}))

// A1 之后：等保通用要求独立成 dengbao_general（8.1.x 国标条款号），
// 供应链专项改用自定义编号 SC.x（不再冒用国标条款号）。
const BASELINES = [
  { id: 'dengbao_general', name: '等保 2.0 通用要求', description: 'GB/T 22239-2019 安全通用要求 8.1 节' },
  { id: 'dbll_v2', name: '供应链安全专项', description: '供应链安全专项控制项（本产品自定义编号 SC.x）' },
  { id: 'financial_2024', name: '金融行业', description: '金融行业供应链安全评估基线（参照 JR/T 0197-2024）' },
  { id: 'basic', name: '基础评估', description: '通用基础供应链安全评估基线' },
]

const CONTROLS = {
  dengbao_general: [
    { id: '8.1.4.1', name: '安全计算环境-身份鉴别', severity: '高危', status: '未覆盖', matched_rules: [], evaluation_items: [] },
    { id: '8.1.4.4', name: '安全计算环境-入侵防范', severity: '严重', status: '未覆盖', matched_rules: [], evaluation_items: [] },
  ],
  dbll_v2: [
    { id: 'SC.1', name: '供应链安全策略', severity: '高危', status: '未覆盖', matched_rules: [], evaluation_items: [] },
    { id: 'SC.4', name: '漏洞管理', severity: '严重', status: '未覆盖', matched_rules: [], evaluation_items: [] },
  ],
  financial_2024: [
    { id: 'F1', name: '开源组件管理', severity: '高危', status: '未覆盖', matched_rules: [], evaluation_items: [] },
  ],
  basic: [
    { id: 'B1', name: '已知漏洞检测', severity: '高危', status: '未覆盖', matched_rules: [], evaluation_items: [] },
  ],
}

function renderPage() {
  return render(
    <MemoryRouter>
      <ComplianceCenter />
    </MemoryRouter>,
  )
}

function LocationProbe() {
  const location = useLocation()
  return <div data-testid="compliance-detail-location">{location.pathname}{location.search}</div>
}

async function selectBaseline(name) {
  fireEvent.mouseDown(screen.getByLabelText('合规基线'))
  const option = await screen.findByText(name)
  // MUI 菜单关闭 + 两个数据请求的状态更新都在同一个 act 作用域内冲刷干净
  await act(async () => {
    fireEvent.click(option)
    await new Promise((resolve) => setTimeout(resolve, 0))
  })
}

describe('合规中心 · 基线选择器', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchComplianceBaselines.mockResolvedValue(BASELINES)
    fetchComplianceControls.mockImplementation((id) => Promise.resolve(CONTROLS[id] || []))
    fetchScanTasks.mockResolvedValue([{ id: 11, status: 'COMPLETED' }])
    checkCompliance.mockImplementation((scanId, baselineId) => Promise.resolve({
      project_name: baselineId === 'financial_2024' ? 'fin-scan' : 'demo-project',
      total_count: 2,
      controls: [],
    }))
  })

  it('latestCompletedScanId_取 id 最大的已完成任务', () => {
    expect(latestCompletedScanId([
      { id: 3, status: 'FAILED' },
      { id: 9, status: 'COMPLETED' },
      { id: 12, status: 'COMPLETED' },
    ])).toBe(12)
    expect(latestCompletedScanId([])).toBe('')
  })

  it('默认选中第一条基线，控制项与合规判定都用它，并展示描述', async () => {
    renderPage()

    await waitFor(() => expect(fetchComplianceControls).toHaveBeenCalledWith('dengbao_general'))
    expect(await screen.findByText('安全计算环境-身份鉴别')).toBeTruthy()
    expect(screen.getByTestId('baseline-description').textContent)
      .toContain('GB/T 22239-2019 安全通用要求')
    // 合规判定必须与控制项列表同一基线
    await waitFor(() => expect(checkCompliance).toHaveBeenCalledWith(11, 'dengbao_general'))
  })

  it('选择器渲染四条基线选项', async () => {
    renderPage()
    await screen.findByText('安全计算环境-身份鉴别')
    await waitFor(() => expect(screen.getByText(/demo-project/)).toBeTruthy())

    fireEvent.mouseDown(screen.getByLabelText('合规基线'))

    const options = await screen.findAllByRole('option')
    expect(options.map((o) => o.textContent)).toEqual(
      ['等保 2.0 通用要求', '供应链安全专项', '金融行业', '基础评估'],
    )
  })

  it('切换基线会按新基线重载控制项与合规判定', async () => {
    renderPage()
    await screen.findByText('安全计算环境-身份鉴别')
    // 等初始基线的判定结果落地，避免旧请求的 setState 落在切换动作之后
    await waitFor(() => expect(screen.getByText(/demo-project/)).toBeTruthy())

    await selectBaseline('金融行业')

    await waitFor(() => expect(fetchComplianceControls).toHaveBeenLastCalledWith('financial_2024'))
    await waitFor(() => expect(checkCompliance).toHaveBeenLastCalledWith(11, 'financial_2024'))
    expect(await screen.findByText('开源组件管理')).toBeTruthy()
    // 判定结果也换成新基线的扫描（fin-scan），而不是停留在旧基线的结果上
    expect(await screen.findByText(/fin-scan/)).toBeTruthy()
    expect(screen.getByTestId('baseline-description').textContent).toContain('JR/T 0197-2024')
  })

  it('无已完成扫描时只展示控制项定义，不调用合规判定', async () => {
    fetchScanTasks.mockResolvedValue([{ id: 3, status: 'FAILED' }])

    renderPage()
    await screen.findByText('安全计算环境-身份鉴别')

    expect(checkCompliance).not.toHaveBeenCalled()
    expect(screen.getByText(/暂无可判定的已完成扫描/)).toBeTruthy()
  })

  it('基线接口失败时展示可读错误', async () => {
    fetchComplianceBaselines.mockRejectedValue(new Error('基线服务不可用'))

    renderPage()

    expect(await screen.findByText('基线服务不可用')).toBeTruthy()
  })

  it('进入详情页时把当前选中的基线带在 URL 上', async () => {
    render(
      <MemoryRouter initialEntries={['/compliance']}>
        <Routes>
          <Route path="/compliance" element={<ComplianceCenter />} />
          <Route path="/compliance/:controlId" element={<LocationProbe />} />
        </Routes>
      </MemoryRouter>,
    )
    await screen.findByText('安全计算环境-身份鉴别')
    await waitFor(() => expect(screen.getByText(/demo-project/)).toBeTruthy())

    await selectBaseline('金融行业')
    await waitFor(() => expect(fetchComplianceControls).toHaveBeenLastCalledWith('financial_2024'))
    expect(await screen.findByText('开源组件管理')).toBeTruthy()

    fireEvent.click(screen.getAllByText('详情')[0])

    expect(await screen.findByTestId('compliance-detail-location').then((el) => el.textContent))
      .toBe('/compliance/F1?baseline=financial_2024')
  })
})
