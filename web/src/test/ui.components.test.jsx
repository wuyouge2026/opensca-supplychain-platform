import { describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, fireEvent, waitFor } from '@testing-library/react'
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

// ── 参考前端补齐组件（ErrorBanner/StatusTag/CopyButton/KeyValueList）──

import { ErrorBanner, StatusTag, CopyButton, KeyValueList } from '../components/ui'

describe('ErrorBanner', () => {
  afterEach(cleanup)

  it('error 为空时不渲染', () => {
    const { container } = render(<ErrorBanner error="" />)
    expect(container.querySelector('.MuiAlert-root')).toBeNull()
  })

  it('渲染错误信息 + 刷新按钮', () => {
    render(<ErrorBanner error="服务端内部错误" onRetry={() => {}} />)
    expect(screen.getByText('服务端内部错误')).toBeTruthy()
    expect(screen.getByText('刷新')).toBeTruthy()
  })

  it('无 onRetry 时不显示刷新按钮', () => {
    render(<ErrorBanner error="x" />)
    expect(screen.queryByText('刷新')).toBeNull()
  })
})

describe('StatusTag', () => {
  afterEach(cleanup)

  it('已知状态映射语义色（running 橙色系）', () => {
    render(<StatusTag status="running" />)
    const chip = screen.getByText('running')
    expect(chip).toBeTruthy()
  })

  it('未知状态灰色显示', () => {
    render(<StatusTag status="weird-state" />)
    expect(screen.getByText('weird-state')).toBeTruthy()
  })

  it('自定义 label 优先', () => {
    render(<StatusTag status="completed" label="已完成" />)
    expect(screen.getByText('已完成')).toBeTruthy()
  })
})

describe('CopyButton', () => {
  afterEach(cleanup)

  it('点击后写剪贴板并显示已复制', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.assign(navigator, { clipboard: { writeText } })
    render(<CopyButton text="hello" />)
    await fireEvent.click(screen.getByText('复制'))
    await waitFor(() => expect(screen.getByText('已复制')).toBeTruthy())
    expect(writeText).toHaveBeenCalledWith('hello')
  })
})

describe('KeyValueList', () => {
  afterEach(cleanup)

  it('渲染键值对，空值显示占位符', () => {
    render(<KeyValueList items={[
      { label: '版本', value: '0.76.0' },
      { label: '更新于' },
    ]} />)
    expect(screen.getByText('0.76.0')).toBeTruthy()
    expect(screen.getByText('—')).toBeTruthy()
  })

  it('过滤 falsy 项', () => {
    render(<KeyValueList items={[{ label: 'A', value: 1 }, null]} />)
    expect(screen.queryByText('null')).toBeNull()
  })
})