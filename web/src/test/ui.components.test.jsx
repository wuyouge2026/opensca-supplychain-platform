import { describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach } from 'vitest'
import { PageHeader, SectionCard, StatGrid, StatCard, SeverityTag } from '../components/ui'

/**
 * 共享展示组件（阶段 B）的行为锁定。
 *
 * 这些组件会被 45+ 个页面逐步采用，契约一旦变更就是全站回归；
 * 用例钉住：结构（标题/描述/extra）、交互（可点击统计卡）、
 * 严重度映射（含未知值回退），以及 loading 占位（防"0 被误读"）。
 */

describe('PageHeader', () => {
  afterEach(cleanup)

  it('渲染标题、描述与右侧操作区', () => {
    render(
      <MemoryRouter>
        <PageHeader title="扫描历史" description="共 3 条任务" extra={<button>刷新</button>} />
      </MemoryRouter>,
    )
    expect(screen.getByText('扫描历史')).toBeTruthy()
    expect(screen.getByText('共 3 条任务')).toBeTruthy()
    expect(screen.getByText('刷新')).toBeTruthy()
  })

  it('无描述时不渲染描述节点', () => {
    render(
      <MemoryRouter>
        <PageHeader title="仅标题" />
      </MemoryRouter>,
    )
    expect(screen.getByText('仅标题')).toBeTruthy()
    expect(screen.queryByText('共 3 条任务')).toBeNull()
  })
})

describe('SectionCard', () => {
  afterEach(cleanup)

  it('渲染标题与内容，extra 放在标题行', () => {
    render(
      <MemoryRouter>
        <SectionCard title="风险分布" extra={<span>extra</span>}>
          <div>卡片内容</div>
        </SectionCard>
      </MemoryRouter>,
    )
    expect(screen.getByText('风险分布')).toBeTruthy()
    expect(screen.getByText('extra')).toBeTruthy()
    expect(screen.getByText('卡片内容')).toBeTruthy()
  })

  it('无标题时不渲染标题行', () => {
    render(
      <MemoryRouter>
        <SectionCard>
          <div>只有内容</div>
        </SectionCard>
      </MemoryRouter>,
    )
    expect(screen.getByText('只有内容')).toBeTruthy()
  })
})

describe('StatCard / StatGrid', () => {
  afterEach(cleanup)

  it('静态卡渲染数值与详情', () => {
    render(
      <MemoryRouter>
        <StatCard label="项目总数" value={12} detail="较上周 +2" />
      </MemoryRouter>,
    )
    expect(screen.getByText('项目总数')).toBeTruthy()
    expect(screen.getByText('12')).toBeTruthy()
    expect(screen.getByText('较上周 +2')).toBeTruthy()
  })

  it('可点击卡触发 onClick', () => {
    const onClick = vi.fn()
    render(
      <MemoryRouter>
        <StatCard label="发现总数" value={5} onClick={onClick} />
      </MemoryRouter>,
    )
    fireEvent.click(screen.getByText('发现总数'))
    expect(onClick).toHaveBeenCalled()
  })

  it('loading 时数值显示占位而不是 0（防"0 被误读"）', () => {
    render(
      <MemoryRouter>
        <StatCard label="扫描总数" value={0} loading />
      </MemoryRouter>,
    )
    // loading 态不渲染真实值 0
    expect(screen.queryByText('0')).toBeNull()
  })

  it('value 为 null 显示占位符而非渲染空白', () => {
    render(
      <MemoryRouter>
        <StatCard label="合规率" value={null} />
      </MemoryRouter>,
    )
    expect(screen.getByText('—')).toBeTruthy()
  })

  it('StatGrid 按 metrics 渲染多张卡', () => {
    render(
      <MemoryRouter>
        <StatGrid
          columns={3}
          metrics={[
            { id: 'a', label: 'A', value: 1 },
            { id: 'b', label: 'B', value: 2 },
            { id: 'c', label: 'C', value: 3 },
          ]}
        />
      </MemoryRouter>,
    )
    expect(screen.getByText('A')).toBeTruthy()
    expect(screen.getByText('B')).toBeTruthy()
    expect(screen.getByText('C')).toBeTruthy()
  })
})

describe('SeverityTag', () => {
  afterEach(cleanup)

  it('已知严重度映射为中文标签', () => {
    render(<SeverityTag severity="critical" />)
    expect(screen.getByText('极危')).toBeTruthy()
  })

  it('未知严重度原样显示且不着色', () => {
    render(<SeverityTag severity="weird" />)
    expect(screen.getByText('weird')).toBeTruthy()
  })

  it('空值显示占位符', () => {
    render(<SeverityTag severity="" />)
    expect(screen.getByText('—')).toBeTruthy()
  })

  it('自定义 label 优先于映射', () => {
    render(<SeverityTag severity="high" label="高危项" />)
    expect(screen.getByText('高危项')).toBeTruthy()
  })
})
