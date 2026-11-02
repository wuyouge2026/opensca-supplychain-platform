import React from 'react'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import SupplyChainGraph, { buildGraphOption, criticalEdgeKeys } from '../pages/SupplyChainGraph'
import { downloadWithAuth, fetchProjects, fetchSupplyChainGraph, getTopologyAppendixUrl } from '../api/client'
vi.mock('../api/client', () => ({
  fetchProjects: vi.fn(),
  fetchSupplyChainGraph: vi.fn(),
  // 附录导出是对外交付物（仅管理员）：这里只断言"用鉴权头拉了正确地址"，不关心落盘
  getTopologyAppendixUrl: vi.fn(() => '/api/projects/30/supply-chain-graph/appendix'),
  downloadWithAuth: vi.fn(),
}))

vi.mock('../charts/QaxdChart', () => ({
  // 拓扑图用 ECharts 渲染，jsdom 里画不了 canvas；这里只关心"传进去的 option 对不对"
  // （A-11：组件已改为 QaxdChart + 模块化 echarts/core 按需引入）
  default: ({ option }) => <div data-testid="echarts" data-option={JSON.stringify(option)} />,
}))

const GRAPH = {
  projectId: 30,
  scanTaskId: 36,
  nodes: [
    { id: 'pkg:generic/project:root', name: 'project', version: '', score: 0, maxSeverity: '', vulnerabilityCount: 0, source: 'sca' },
    { id: 'pkg:generic/axios@0.21.1', name: 'axios', version: '0.21.1', score: 31, maxSeverity: 'high', vulnerabilityCount: 3, source: 'sca' },
    { id: 'pkg:generic/lodash@4.17.20', name: 'lodash', version: '4.17.20', score: 28, maxSeverity: 'high', vulnerabilityCount: 2, source: 'sca' },
  ],
  edges: [
    { from: 'pkg:generic/project:root', to: 'pkg:generic/axios@0.21.1' },
    { from: 'pkg:generic/project:root', to: 'pkg:generic/lodash@4.17.20' },
  ],
  criticalPath: ['pkg:generic/project:root', 'pkg:generic/axios@0.21.1'],
  stats: { nodes: 3, edges: 2, maxDepth: 1, roots: 1, unresolvedDependencies: 0, cycles: 0 },
  summary: { topNodes: [{ id: 'pkg:generic/axios@0.21.1', name: 'axios', version: '0.21.1', score: 31, maxSeverity: 'high', source: 'sca' }], criticalPath: [] },
  notice: '',
}

function renderPage(initialPath = '/') {
  return render(<MemoryRouter initialEntries={[initialPath]}><SupplyChainGraph /></MemoryRouter>)
}

describe('供应链拓扑页', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchProjects.mockResolvedValue([{ id: 30, name: 'ft-01-React' }])
    fetchSupplyChainGraph.mockResolvedValue(GRAPH)
  })

  it('按项目拉取拓扑并渲染统计与 Top 节点', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByLabelText('topology-top-nodes')).toBeTruthy())
    expect(fetchSupplyChainGraph).toHaveBeenCalledWith('30')
    expect(screen.getByText('节点 3')).toBeTruthy()
    expect(screen.getByText('依赖边 2')).toBeTruthy()
    expect(screen.getByText('axios')).toBeTruthy()
    expect(screen.getByText('31')).toBeTruthy()
  })

  it('数据不完整时把服务端 notice 原样展示（不能只画孤立节点）', async () => {
    fetchSupplyChainGraph.mockResolvedValue({
      ...GRAPH,
      edges: [],
      criticalPath: [],
      notice: '已解析 2 个组件，但 SBOM 中没有依赖关系，因此只能显示孤立节点',
    })
    renderPage()

    await waitFor(() => expect(screen.getByLabelText('topology-notice')).toBeTruthy())
    expect(screen.getByLabelText('topology-notice').textContent).toContain('只能显示孤立节点')
  })

  it('关键路径只高亮路径上的边', () => {
    const keys = criticalEdgeKeys(GRAPH)
    expect([...keys]).toEqual(['pkg:generic/project:root->pkg:generic/axios@0.21.1'])

    const option = buildGraphOption(GRAPH)
    const links = option.series[0].links
    const highlighted = links.filter((l) => l.lineStyle.width === 3)
    expect(highlighted).toHaveLength(1)
    expect(highlighted[0].target).toBe('pkg:generic/axios@0.21.1')
  })

  it('节点大小与颜色反映风险分（0 分节点不夸大）', () => {
    const option = buildGraphOption(GRAPH)
    const data = option.series[0].data
    const axios = data.find((n) => n.id === 'pkg:generic/axios@0.21.1')
    const root = data.find((n) => n.id === 'pkg:generic/project:root')

    expect(axios.symbolSize).toBeGreaterThan(root.symbolSize)
    expect(axios.itemStyle.color).not.toBe('#999999')
    expect(root.itemStyle.color).toBe('#999999')
  })

  it('加载失败时展示可读错误', async () => {
    fetchSupplyChainGraph.mockRejectedValue(new Error('拓扑数据加载失败'))
    renderPage()

    await waitFor(() => expect(screen.getByText('拓扑数据加载失败')).toBeTruthy())
  })

  // 深链：分享/取证都要能直接指向某个项目，而不是"列表里的第一个"
  it('带 ?project= 深链时按该项目建设即拉取，忽略列表首个', async () => {
    fetchProjects.mockResolvedValue([{ id: 11, name: 'ft-10-审计与权限' }, { id: 30, name: 'ft-01-React' }])
    renderPage('/?project=30')

    await waitFor(() => expect(fetchSupplyChainGraph).toHaveBeenCalledWith('30'))
  })

  it('深链里的项目不在列表时退回列表首个，不用不存在的 id 去请求', async () => {
    fetchProjects.mockResolvedValue([{ id: 11, name: 'ft-10-审计与权限' }])
    renderPage('/?project=999')

    await waitFor(() => expect(fetchSupplyChainGraph).toHaveBeenCalledWith('11'))
  })

  // 附录是报告"供应链拓扑"章节的落地形式（主报告在扫描时生成、拓扑是扫描后算的，
  // 两者口径并列）：导出必须走鉴权头拿服务端生成的 HTML，而不是前端自己拼。
  it('导出拓扑附录时按项目拉取服务端生成的 HTML', async () => {
    downloadWithAuth.mockResolvedValue(undefined)
    renderPage()
    await waitFor(() => expect(screen.getByLabelText('topology-top-nodes')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('topology-appendix'))

    await waitFor(() => expect(downloadWithAuth).toHaveBeenCalledTimes(1))
    expect(getTopologyAppendixUrl).toHaveBeenCalledWith('30')
    expect(downloadWithAuth.mock.calls[0][0]).toBe('/api/projects/30/supply-chain-graph/appendix')
  })

  it('附录导出失败（如非管理员 403）时给出可读提示，不静默失败', async () => {
    downloadWithAuth.mockRejectedValue(new Error('下载失败: HTTP 403'))
    renderPage()
    await waitFor(() => expect(screen.getByLabelText('topology-top-nodes')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('topology-appendix'))

    await waitFor(() => expect(screen.getByText('下载失败: HTTP 403')).toBeTruthy())
  })
})