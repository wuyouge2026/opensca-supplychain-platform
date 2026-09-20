import React from 'react'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import LicensePolicy, { ACTION_STYLE, buildSummaryCards } from '../pages/LicensePolicy'
import {
  applyLicensePolicyTemplate,
  deleteLicensePolicy,
  downloadWithAuth,
  fetchLicenseEvaluation,
  fetchLicensePolicies,
  fetchProjects,
  fetchSpdxLicenseIds,
  getLicenseAppendixUrl,
  upsertLicensePolicy,
} from '../api/client'

vi.mock('../api/client', () => ({
  fetchProjects: vi.fn(),
  fetchLicenseEvaluation: vi.fn(),
  fetchLicensePolicies: vi.fn(),
  fetchSpdxLicenseIds: vi.fn(),
  upsertLicensePolicy: vi.fn(),
  deleteLicensePolicy: vi.fn(),
  applyLicensePolicyTemplate: vi.fn(),
  getLicenseAppendixUrl: vi.fn(() => '/api/projects/30/license-policy/appendix'),
  downloadWithAuth: vi.fn(),
}))

const EVALUATION = {
  projectId: 30,
  summary: { total: 3, allow: 1, review: 1, deny: 1, undeclared: 1, policyCount: 16, hasFallback: true },
  components: [
    {
      assetId: 1, name: 'axios', version: '0.21.1', license: 'MIT', action: 'ALLOW',
      matchedRule: 'MIT', obligation: '保留版权与许可证文本', reason: '按许可证 MIT 判定；命中规则 MIT',
    },
    {
      assetId: 2, name: 'left-pad', version: '1.0.0', license: '', action: 'REVIEW',
      matchedRule: '*', obligation: '未在策略中声明的许可证一律人工审查',
      reason: '组件未声明许可证：按需审查处理（不猜许可证）',
    },
    {
      assetId: 3, name: 'svc', version: '2.0.0', license: 'AGPL-3.0-only', action: 'DENY',
      matchedRule: 'AGPL-3.0-only', obligation: '网络服务即触发开源义务',
      reason: '按许可证 AGPL-3.0-only 判定；命中规则 AGPL-3.0-only',
    },
  ],
  notice: '当前租户尚未配置任何许可证策略，因此所有组件均为「需审查」——这不是通过',
}

const POLICIES = [
  { licenseId: 'MIT', action: 'ALLOW', obligation: '保留版权与许可证文本', note: null },
  { licenseId: '*', action: 'REVIEW', obligation: '未声明的许可证一律人工审查', note: null },
]

function renderPage() {
  return render(<MemoryRouter><LicensePolicy /></MemoryRouter>)
}

describe('许可证策略页', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchProjects.mockResolvedValue([{ id: 30, name: 'ft-01-React' }])
    fetchLicenseEvaluation.mockResolvedValue(EVALUATION)
    fetchLicensePolicies.mockResolvedValue(POLICIES)
    fetchSpdxLicenseIds.mockResolvedValue({
      available: true,
      licenseListVersion: '3.29.0',
      total: 740,
      licenses: [
        { id: 'MIT', name: 'MIT License', deprecated: false },
        { id: 'Apache-2.0', name: 'Apache License 2.0', deprecated: false },
        { id: 'GPL-3.0', name: 'GNU General Public License v3.0 only', deprecated: true },
      ],
    })
  })

  it('按项目拉取判定并渲染三类结论与未声明数量', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByLabelText('license-components')).toBeTruthy())
    expect(fetchLicenseEvaluation).toHaveBeenCalledWith('30')
    expect(screen.getByLabelText('license-allow').textContent).toBe('1')
    expect(screen.getByLabelText('license-review').textContent).toBe('1')
    expect(screen.getByLabelText('license-deny').textContent).toBe('1')
    expect(screen.getByLabelText('license-undeclared').textContent).toBe('1')
    expect(screen.getByText('axios')).toBeTruthy()
    // 未声明许可证必须显示成"（未声明）"，不能留空让人以为无许可证
    expect(screen.getByText('（未声明）')).toBeTruthy()
  })

  it('把服务端 notice 原样展示（需审查不等于通过）', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByLabelText('license-notice')).toBeTruthy())
    expect(screen.getByLabelText('license-notice').textContent).toContain('这不是通过')
  })

  it('拒绝结论同时给出命中规则与义务', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByLabelText('license-components')).toBeTruthy())
    // AGPL-3.0-only 同时出现在"许可证"列与"命中规则"列，故用 getAllByText
    expect(screen.getAllByText('AGPL-3.0-only').length).toBeGreaterThanOrEqual(2)
    expect(screen.getByText('网络服务即触发开源义务')).toBeTruthy()
  })

  it('非管理员读策略配置时给出原因而不是静默隐藏', async () => {
    fetchLicensePolicies.mockRejectedValue(new Error('需要管理员权限'))
    renderPage()

    await waitFor(() => expect(screen.getByLabelText('license-policy-error')).toBeTruthy())
    expect(screen.getByLabelText('license-policy-error').textContent).toContain('需要管理员权限')
  })

  it('导入模板后刷新策略与判定', async () => {
    applyLicensePolicyTemplate.mockResolvedValue({ inserted: 16 })
    renderPage()
    await waitFor(() => expect(screen.getByLabelText('license-policies')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('license-template'))

    await waitFor(() => expect(applyLicensePolicyTemplate).toHaveBeenCalledTimes(1))
    // 模板只是补条目，页面必须重新取数，不能乐观更新出"已完成"的假象
    await waitFor(() => expect(fetchLicensePolicies).toHaveBeenCalledTimes(2))
    expect(fetchLicenseEvaluation).toHaveBeenCalledTimes(2)
  })

  it('删除策略后刷新', async () => {
    deleteLicensePolicy.mockResolvedValue(undefined)
    renderPage()
    await waitFor(() => expect(screen.getByLabelText('license-delete-MIT')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('license-delete-MIT'))

    await waitFor(() => expect(deleteLicensePolicy).toHaveBeenCalledWith('MIT'))
    await waitFor(() => expect(fetchLicensePolicies).toHaveBeenCalledTimes(2))
  })

  it('导出义务与结论附录走鉴权下载', async () => {
    downloadWithAuth.mockResolvedValue(undefined)
    renderPage()
    await waitFor(() => expect(screen.getByLabelText('license-appendix')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('license-appendix'))

    await waitFor(() => expect(downloadWithAuth).toHaveBeenCalledTimes(1))
    expect(getLicenseAppendixUrl).toHaveBeenCalledWith('30')
    expect(downloadWithAuth.mock.calls[0][0]).toBe('/api/projects/30/license-policy/appendix')
  })

  it('导出失败时给可读提示，不静默失败', async () => {
    downloadWithAuth.mockRejectedValue(new Error('下载失败: HTTP 403'))
    renderPage()
    await waitFor(() => expect(screen.getByLabelText('license-appendix')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('license-appendix'))

    await waitFor(() => expect(screen.getByText('下载失败: HTTP 403')).toBeTruthy())
  })

  // SPDX 清单的作用不是"限制填写"，而是把"填错了"这件事说出来——写错的 ID 不会报错，
  // 只会静默落进兜底档（需审查），看起来像谨慎，实际是配置没生效。
  it('SPDX 清单里有的 ID 不提示拼写问题', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByLabelText('license-add')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('license-add'))
    fireEvent.change(screen.getByLabelText('license-form-id'), { target: { value: 'MIT' } })

    expect(screen.queryByText(/不在 SPDX 清单中/)).toBeNull()
  })

  it('清单里没有的 ID 提示拼写，但不阻止保存', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByLabelText('license-add')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('license-add'))
    fireEvent.change(screen.getByLabelText('license-form-id'), { target: { value: 'Apache2' } })

    await waitFor(() => expect(screen.getByText(/不在 SPDX 清单中/)).toBeTruthy())
    // 只提示不阻断：确实存在自定义标识，规则是否命中由服务端兜底档负责
    expect(screen.getByRole('button', { name: '保存' })).not.toBeDisabled()
  })

  it('兜底规则 * 不触发拼写提示', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByLabelText('license-add')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('license-add'))
    fireEvent.change(screen.getByLabelText('license-form-id'), { target: { value: '*' } })

    expect(screen.queryByText(/不在 SPDX 清单中/)).toBeNull()
  })

  it('清单未就绪时不提示，避免把"没数据"读成"填错了"', async () => {
    fetchSpdxLicenseIds.mockResolvedValue({ available: false, licenses: [], notice: '清单未就绪' })
    renderPage()
    await waitFor(() => expect(screen.getByLabelText('license-add')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('license-add'))
    fireEvent.change(screen.getByLabelText('license-form-id'), { target: { value: 'Apache2' } })

    expect(screen.queryByText(/不在 SPDX 清单中/)).toBeNull()
  })

  it('汇总卡缺字段时按 0 处理，不渲染 undefined', () => {
    const cards = buildSummaryCards({})
    expect(cards.map((c) => c.value)).toEqual([0, 0, 0, 0])
    expect(ACTION_STYLE.DENY.label).toBe('拒绝')
    expect(ACTION_STYLE.REVIEW.label).toBe('需审查')
    expect(ACTION_STYLE.ALLOW.label).toBe('通过')
  })

  it('策略为空时提示"全部会被判为需审查"并给出下一步', async () => {
    fetchLicensePolicies.mockResolvedValue([])
    renderPage()

    // notice 与空态提示都提到"未配置策略"，这里锁的是空态那条给出的下一步动作
    await waitFor(() => expect(screen.getByText(/可点「导入默认模板」/)).toBeTruthy())
    expect(screen.getAllByText(/尚未配置任何/).length).toBeGreaterThanOrEqual(1)
  })
})