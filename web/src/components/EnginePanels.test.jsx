import { describe, expect, it } from 'vitest'
import { ENGINE_SOURCES, findingSource, groupByEngine, severityKey } from './EnginePanels'

const SOURCES = [
  { source: 'osv-scanner', label: 'OSV' },
  { source: 'secret-builtin', label: '密钥' },
  { source: 'provenance', label: '溯源' },
]

describe('findingSource', () => {
  it('取 rawJson.extra_data.source', () => {
    expect(findingSource({ rawJson: { extra_data: { source: 'secret-builtin' } } })).toBe('secret-builtin')
  })

  it('多引擎命中取主来源（与扫描服务拆分口径一致）', () => {
    expect(findingSource({ rawJson: { extra_data: { source: 'osv-scanner+trivy' } } })).toBe('osv-scanner')
  })

  it('兼容 snake_case 的 raw_json', () => {
    expect(findingSource({ raw_json: { extra_data: { scanner: 'trivy' } } })).toBe('trivy')
  })

  it('没有 source 时回落 rule_id 前缀', () => {
    expect(findingSource({ rawJson: { rule_id: 'SECRET-001' } })).toBe('secret')
  })

  it('什么都没有时返回未知，不抛异常', () => {
    expect(findingSource({})).toBe('未知')
    expect(findingSource(null)).toBe('未知')
  })
})

describe('severityKey', () => {
  it('英文与中文标签都能归一', () => {
    expect(severityKey('critical')).toBe('critical')
    expect(severityKey('严重')).toBe('critical')
    expect(severityKey('HIGH')).toBe('high')
    expect(severityKey('中')).toBe('medium')
  })

  it('无法识别时归 unknown（而不是丢掉）', () => {
    expect(severityKey('')).toBe('unknown')
    expect(severityKey(undefined)).toBe('unknown')
  })
})

describe('groupByEngine', () => {
  it('按引擎计数并给出严重度分布', () => {
    const panels = groupByEngine(
      [
        { severity: 'high', rawJson: { extra_data: { source: 'osv-scanner' } } },
        { severity: 'critical', rawJson: { extra_data: { source: 'osv-scanner' } } },
        { severity: '中', rawJson: { extra_data: { source: 'secret-builtin' } } },
      ],
      SOURCES,
    )
    const bySource = Object.fromEntries(panels.map((panel) => [panel.source, panel]))
    expect(bySource['osv-scanner'].count).toBe(2)
    expect(bySource['osv-scanner'].bySeverity).toEqual({ high: 1, critical: 1 })
    expect(bySource['secret-builtin'].count).toBe(1)
  })

  it('清单里 0 条的引擎也要出现（"没开"与"0 条"要分得清）', () => {
    const panels = groupByEngine([{ severity: 'high', rawJson: { extra_data: { source: 'osv-scanner' } } }], SOURCES)
    expect(panels).toHaveLength(3)
    expect(panels.find((panel) => panel.source === 'provenance').count).toBe(0)
  })

  it('清单外的来源也要显示出来（不能因为清单没写就吞掉数据）', () => {
    const panels = groupByEngine([{ severity: 'low', rawJson: { extra_data: { source: 'new-engine' } } }], SOURCES)
    expect(panels.map((panel) => panel.source)).toContain('new-engine')
    expect(panels[0].source).toBe('new-engine')
  })

  it('空列表不报错', () => {
    expect(groupByEngine([], SOURCES)).toHaveLength(3)
    expect(groupByEngine(undefined, SOURCES).every((panel) => panel.count === 0)).toBe(true)
  })

  it('默认清单覆盖 15 个引擎且键唯一', () => {
    expect(ENGINE_SOURCES).toHaveLength(15)
    expect(new Set(ENGINE_SOURCES.map((item) => item.source)).size).toBe(15)
  })
})
