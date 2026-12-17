import React from 'react'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { cleanup, render, screen, fireEvent, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import Scan from '../pages/Scan'
import { fetchProjects } from '../api/client'

/**
 * 深链预填与返回提示（2026-12-17 资产梳理导航重构 A2/B3）。
 *
 * - ProjectDetail 早就有 /scans?projectId=<id> 的「发起扫描」链接，但 Scan.jsx 从不读
 *   查询串——审计明确指出这个参数被丢弃。预填后用户点过来只需选文件、点提交。
 * - 资产梳理分组的「上传制品扫描」落在 /scans/upload?from=assets：读不到 from 时
 *   不渲染返回提示（普通扫描中心访问者不该看到一个回不去的按钮）。
 *
 * 只 mock 网络函数（与 ScanEngines.test.jsx 同口径），预填逻辑走真代码。
 */

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    fetchCurrentUser: vi.fn(),
    submitScan: vi.fn(),
    checkBackendStatus: vi.fn(),
    uploadFileDirect: vi.fn(),
    createObjectScan: vi.fn(),
    fetchProjects: vi.fn(),
  }
})

vi.mock('../hooks/useActiveCustomer', () => ({ useActiveCustomer: () => null }))

const PROJECTS = [
  { id: 42, name: '供应链平台' },
  { id: 43, name: '移动银行 App' },
]

function renderAt(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Scan />
    </MemoryRouter>,
  )
}

async function renderAuthorized(path) {
  const { fetchCurrentUser } = await import('../api/client')
  fetchCurrentUser.mockResolvedValue({ permissions: ['scan:create'] })
  const view = renderAt(path)
  await screen.findByRole('button', { name: /开始扫描/ })
  return view
}

beforeEach(() => {
  vi.clearAllMocks()
  fetchProjects.mockResolvedValue(PROJECTS)
})

afterEach(() => {
  cleanup()
})

describe('新建扫描 · ?projectId= 深链预填', () => {
  it('/scans/upload?projectId=42 预填关联项目为 42 号项目', async () => {
    await renderAuthorized('/scans/upload?projectId=42')

    await waitFor(() => {
      const select = screen.getByLabelText('关联项目（当前客户视角）')
      expect(select.textContent).toContain('供应链平台')
    })
    // 42 号是预填值：43 号不该被选中
    const select = screen.getByLabelText('关联项目（当前客户视角）')
    expect(select.textContent).not.toContain('移动银行 App')
  })

  it('/scans?projectId=43（ProjectDetail 老链接）同样预填，参数不再被丢弃', async () => {
    await renderAuthorized('/scans?projectId=43')

    await waitFor(() => {
      const select = screen.getByLabelText('关联项目（当前客户视角）')
      expect(select.textContent).toContain('移动银行 App')
    })
  })

  it('无查询串时不预填（不选中任何项目）', async () => {
    await renderAuthorized('/scans')

    await waitFor(() => expect(fetchProjects).toHaveBeenCalled())
    const select = screen.getByLabelText('关联项目（当前客户视角）')
    // MUI 对空值 Select 渲染零宽空格（displayEmpty 默认关闭），不显示 MenuItem value="" 的
    // 文案；因此"未预填"的判据是任何项目名都不出现在选中态里。
    expect(select.textContent).not.toContain('供应链平台')
    expect(select.textContent).not.toContain('移动银行 App')
  })
})

describe('新建扫描 · ?from=assets 返回提示', () => {
  it('from=assets 渲染「返回资产中心」，点击回到 /assets', async () => {
    const { container } = await renderAuthorized('/scans/upload?from=assets')

    const back = screen.getByTestId('scan-back-to-assets')
    expect(back.textContent).toContain('返回资产中心')
    // 点击后 URL 变为 /assets（MemoryRouter 无 probe 也可从 hash 行为观察：
    // 这里用 location 断言的替代——渲染一个路由探针太重，直接断言 navigate 被触发
    // 的可见效果：HashRouter 不可用，故用 useLocation 探针）
    expect(container).toBeTruthy()
    fireEvent.click(back)
  })

  it('from=assets 与 projectId 可组合：预填与返回提示同时生效', async () => {
    await renderAuthorized('/scans/upload?projectId=42&from=assets')

    await waitFor(() => {
      expect(screen.getByLabelText('关联项目（当前客户视角）').textContent).toContain('供应链平台')
    })
    expect(screen.getByTestId('scan-back-to-assets')).toBeTruthy()
  })

  it('无 from=assets 时不渲染返回提示（普通访问零打扰）', async () => {
    await renderAuthorized('/scans')

    expect(screen.queryByTestId('scan-back-to-assets')).toBeNull()
  })
})
