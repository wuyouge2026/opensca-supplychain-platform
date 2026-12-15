import React from 'react'
import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import ComplianceDetail from '../pages/ComplianceDetail'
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

const BASELINES = [
  { id: 'dengbao_general', name: '等保 2.0 通用要求', description: 'GB/T 22239-2019 安全通用要求 8.1 节' },
  { id: 'dbll_v2', name: '供应链安全专项', description: '供应链安全专项控制项（本产品自定义编号 SC.x）' },
]

// 控制项定义来自 GET /compliance/controls（status 恒为“未覆盖”，matched_rules 为空）；
// 真正的判定结果只能来自 GET /compliance/check/:scanId。
const CONTROL_811 = {
  id: '8.1.4.1',
  name: '安全计算环境-身份鉴别',
  description: '应对登录的用户进行身份标识和鉴别，身份标识具有唯一性',
  evaluation_items: ['应对登录用户进行身份标识和鉴别', '口令应具有足够复杂度并定期更换'],
  matched_rules: [],
  status: '未覆盖',
  severity: '高危',
}

const CHECK_811 = {
  project_name: 'demo-project',
  scan_id: '11',
  controls: [
    {
      ...CONTROL_811,
      status: '不符合',
      matched_rules: ['MALICIOUS', 'AI_MALICIOUS'],
    },
  ],
  compliant_count: 0,
  partial_count: 0,
  non_compliant_count: 1,
  uncovered_count: 0,
  total_count: 1,
  overall_status: '不符合',
}

function renderPage(controlId, baseline = 'dengbao_general') {
  const entry = baseline
    ? `/compliance/${controlId}?baseline=${baseline}`
    : `/compliance/${controlId}`
  return render(
    <MemoryRouter initialEntries={[entry]}>
      <Routes>
        <Route path="/compliance/:controlId" element={<ComplianceDetail />} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('合规控制项详情', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchComplianceBaselines.mockResolvedValue(BASELINES)
    fetchComplianceControls.mockResolvedValue([CONTROL_811])
    fetchScanTasks.mockResolvedValue([{ id: 11, status: 'COMPLETED' }])
    checkCompliance.mockResolvedValue(CHECK_811)
  })

  it('渲染接口返回的真实控制项，而不是旧 mock 的入侵防范', async () => {
    renderPage('8.1.4.1')

    expect(await screen.findByText('安全计算环境-身份鉴别')).toBeVisible()
    expect(fetchComplianceControls).toHaveBeenCalledWith('dengbao_general')
    expect(screen.getByText('8.1.4.1')).toBeVisible()
    expect(screen.getByText('高危')).toBeVisible()
    expect(screen.getByText('应对登录的用户进行身份标识和鉴别，身份标识具有唯一性')).toBeVisible()

    // 旧 mock 的 8.1.4 / relatedFindings / recommendation 都不应再出现
    expect(screen.queryByText('入侵防范')).toBeNull()
    expect(screen.queryByText('检测到恶意包 event-stream@3.3.6')).toBeNull()
    expect(screen.queryByText(/建议升级至最新版本/)).toBeNull()
  })

  it('展示 evaluation_items', async () => {
    renderPage('8.1.4.1')

    expect(await screen.findByText('应对登录用户进行身份标识和鉴别')).toBeVisible()
    expect(screen.getByText('口令应具有足够复杂度并定期更换')).toBeVisible()
  })

  it('完成扫描的判定结果里 matched_rules 非空时逐条展示规则 id', async () => {
    renderPage('8.1.4.1')

    expect(await screen.findByText('MALICIOUS')).toBeVisible()
    expect(screen.getByText('AI_MALICIOUS')).toBeVisible()
    expect(screen.getByText('不符合')).toBeVisible()
    expect(checkCompliance).toHaveBeenCalledWith(11, 'dengbao_general')
    // 真实字段只是字符串数组，不应再渲染虚构的 relatedFindings 结构
    expect(screen.queryByText('关联发现')).toBeNull()
    expect(screen.queryByText(/MALICIOUS_001/)).toBeNull()
  })

  it('matched_rules 为空时给出明确的空状态', async () => {
    checkCompliance.mockResolvedValue({
      ...CHECK_811,
      controls: [{ ...CONTROL_811, status: '未覆盖', matched_rules: [] }],
    })
    renderPage('8.1.4.1')

    expect(await screen.findByText('安全计算环境-身份鉴别')).toBeVisible()
    expect(await screen.findByText('暂无匹配规则')).toBeVisible()
  })

  it('URL 里没有 baseline 时回落到 fetchComplianceBaselines 的第一条基线', async () => {
    renderPage('8.1.4.1', '')

    await waitFor(() => expect(fetchComplianceBaselines).toHaveBeenCalled())
    await waitFor(() => expect(fetchComplianceControls).toHaveBeenCalledWith('dengbao_general'))
    expect(await screen.findByText('安全计算环境-身份鉴别')).toBeVisible()
  })

  it('未知 controlId 展示可读提示而不是空白页', async () => {
    renderPage('9.9.9')

    expect(await screen.findByText(/没有这个控制项/)).toBeVisible()
    expect(screen.queryByText('身份鉴别')).toBeNull()
  })

  it('没有已完成扫描时只展示控制项定义，且不调用合规判定', async () => {
    fetchScanTasks.mockResolvedValue([{ id: 3, status: 'FAILED' }])

    renderPage('8.1.4.1')

    expect(await screen.findByText('安全计算环境-身份鉴别')).toBeVisible()
    expect(await screen.findByText(/暂无可判定的已完成扫描/)).toBeVisible()
    expect(checkCompliance).not.toHaveBeenCalled()
  })

  it('控制项接口失败时展示可读错误且不崩溃', async () => {
    fetchComplianceControls.mockRejectedValue(new Error('控制项服务不可用'))

    renderPage('8.1.4.1')

    expect(await screen.findByText('控制项服务不可用')).toBeVisible()
    expect(screen.getByText('返回合规中心')).toBeVisible()
  })

  it('合规判定接口失败时展示可读错误', async () => {
    checkCompliance.mockRejectedValue(new Error('合规检查服务不可用'))

    renderPage('8.1.4.1')

    expect(await screen.findByText('合规检查服务不可用')).toBeVisible()
    // 定义仍可阅读，不因判定失败整页空白
    expect(screen.getByText('安全计算环境-身份鉴别')).toBeVisible()
  })
})
