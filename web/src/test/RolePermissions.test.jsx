import React from 'react'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import RolePermissions from '../pages/RolePermissions'
import request from '../sdk/request'

/**
 * 角色权限矩阵页（Task 8）行为锁定。
 *
 * 只 mock axios 实例（sdk/request）：页面 → api/client 的 getPermissions /
 * saveRolePermissions → HTTP 的整条链路都是真代码，因此这里断言的 PUT 是
 * 真正会发出去的那一个（url / method / body），而不是 mock 的中间层。
 *
 * 两条口径必须在测试里钉死：
 * 1. 保存是**覆盖式**——payload 必须是该角色保存后的完整权限数组；只发增量会把
 *    没动过的授权一并删掉。
 * 2. 停用（enabled=false）的权限也照样渲染、勾选状态取自既有授权；否则管理员
 *    一保存，这些授权行就被静默删除。
 */

vi.mock('../sdk/request', () => ({ default: vi.fn() }))

const CATALOG = [
  { code: 'finding:retest', name: '发起复测', module: 'finding', description: '对已处置风险发起复测', enabled: true },
  { code: 'finding:review', name: '风险复核', module: 'finding', description: '确认/误报/已修复/不修复', enabled: true },
  { code: 'remediation:draft', name: '整改草稿维护', module: 'remediation', description: '创建/修改/删除整改草稿', enabled: true },
  { code: 'scan:cancel', name: '取消扫描', module: 'scan', description: '取消进行中的扫描', enabled: false },
  { code: 'scan:create', name: '发起扫描', module: 'scan', description: '创建扫描任务', enabled: true },
  { code: 'report:export', name: '报告导出', module: 'report', description: '生成/导出项目报告（含 Copilot 报告生成动作 report.generate）', enabled: true },
]

const ADMIN_GRANTS = CATALOG.map((p) => p.code)
// 故意让停用项（scan:cancel）也带授权：保存时不得丢
const USER_GRANTS = ['finding:retest', 'finding:review', 'scan:cancel', 'scan:create']
// V28 的种子口径：CUSTOMER 只授 portal:view
const CUSTOMER_GRANTS = ['portal:view']

function matrixResponse() {
  return {
    catalog: CATALOG,
    grants: { ADMIN: ADMIN_GRANTS, USER: USER_GRANTS, CUSTOMER: CUSTOMER_GRANTS },
    adminAlwaysAll: true,
  }
}

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/system/permissions']}>
      <RolePermissions />
    </MemoryRouter>,
  )
}

beforeEach(() => {
  request.mockReset()
  request.mockResolvedValue({ data: matrixResponse() })
})

afterEach(() => {
  cleanup()
})

describe('角色权限矩阵 · 渲染', () => {
  it('按模块分组渲染权限矩阵（行=权限，列=ADMIN/USER/CUSTOMER）', async () => {
    renderPage()

    await waitFor(() => expect(screen.getByText('风险复核')).toBeTruthy())
    expect(screen.getByText('发起扫描')).toBeTruthy()
    // 同一 module 的权限归到同一组（分组标题可见）
    expect(screen.getByText('风险处置')).toBeTruthy()
    expect(screen.getByText('扫描')).toBeTruthy()
    // 三列都渲染
    expect(screen.getByText('ADMIN')).toBeTruthy()
    expect(screen.getByText('USER')).toBeTruthy()
    expect(screen.getByText('CUSTOMER')).toBeTruthy()
  })

  it('提示管理员恒有全部权限，勾选只影响非管理员角色', async () => {
    renderPage()

    const note = await screen.findByText(/管理员恒有全部权限/)
    expect(note.textContent).toContain('非管理员角色')
  })

  it('说明前端按钮隐藏的覆盖范围，不让人误以为全站都按权限隐藏', async () => {
    renderPage()

    const note = await screen.findByText(/按钮隐藏覆盖/)
    expect(note.textContent).toContain('发起扫描')
    expect(note.textContent).toContain('checklist:manage')
    expect(note.textContent).toContain('403')
  })

  it('停用权限仍然渲染、标记停用，勾选状态反映既有授权', async () => {
    renderPage()

    await screen.findByText('取消扫描')
    expect(screen.getAllByText('停用').length).toBeGreaterThan(0)
    expect(screen.getByLabelText('USER scan:cancel').checked).toBe(true)
  })
})

describe('角色权限矩阵 · CUSTOMER 只读列（2026-12-17 P1）', () => {
  it('CUSTOMER 列展示 portal:view 归属且不可编辑', async () => {
    renderPage()

    await screen.findByText('风险复核')
    // portal:view 不在 catalog（V28 只授给 CUSTOMER），但列必须存在并说明口径
    expect(screen.getByText('CUSTOMER')).toBeTruthy()
    // 门户角色说明
    expect(screen.getByText(/门户角色的授权由后端角色级硬隔离维护/)).toBeTruthy()
    // CUSTOMER 列全部只读
    for (const permission of CATALOG) {
      const box = screen.getByLabelText(`CUSTOMER ${permission.code}`)
      expect(box.disabled).toBe(true)
    }
  })

  it('CUSTOMER 列不随 USER 勾选联动（保存仍只发 USER 的集合）', async () => {
    renderPage()

    const review = await screen.findByLabelText('USER finding:review')
    fireEvent.click(review)
    fireEvent.click(screen.getByRole('button', { name: /保存/ }))

    await waitFor(() => expect(request.mock.calls.some(([config]) => config.method === 'put')).toBe(true))
    const [config] = request.mock.calls.find(([call]) => call.method === 'put')
    expect(config.url).toBe('/system/permissions/USER')
    expect(config.data.permissions).not.toContain('portal:view')
  })
})

describe('角色权限矩阵 · report:export 生效范围注释（2026-12-17 P1）', () => {
  it('report:export 行下有生效范围提示，说明三个报告端点 + Copilot + 门户口径', async () => {
    renderPage()

    const hint = await screen.findByTestId('report-export-coverage')
    expect(hint.textContent).toContain('download')
    expect(hint.textContent).toContain('generate')
    expect(hint.textContent).toContain('composite')
    expect(hint.textContent).toContain('Copilot')
    expect(hint.textContent).toContain('portal:view')
  })

  it('非 report:export 行没有生效范围提示', async () => {
    renderPage()

    await screen.findByText('发起扫描')
    expect(screen.getAllByTestId('report-export-coverage')).toHaveLength(1)
  })
})

describe('角色权限矩阵 · ADMIN 列只读', () => {
  it('ADMIN 列全部勾选且不可编辑', async () => {
    renderPage()

    await screen.findByLabelText('ADMIN finding:review')
    for (const permission of CATALOG) {
      const box = screen.getByLabelText(`ADMIN ${permission.code}`)
      expect(box.checked).toBe(true)
      expect(box.disabled).toBe(true)
    }
  })
})

describe('角色权限矩阵 · 保存', () => {
  it('保存调用覆盖式接口：payload 是完整权限数组，不是增量', async () => {
    renderPage()

    const review = await screen.findByLabelText('USER finding:review')
    fireEvent.click(review) // 取消这一项
    fireEvent.click(screen.getByRole('button', { name: /保存/ }))

    await waitFor(() => expect(request.mock.calls.some(([config]) => config.method === 'put')).toBe(true))
    const [config] = request.mock.calls.find(([call]) => call.method === 'put')

    expect(config.url).toBe('/system/permissions/USER')
    expect(config.data).toEqual({
      // 完整数组（按 catalog 顺序）：未改动的授权与停用项都必须在
      permissions: ['finding:retest', 'scan:cancel', 'scan:create'],
    })
    // 增量语义只会发「被取消的那一项」，这里显式钉住「没动过的不能丢」
    expect(config.data.permissions).toContain('scan:create')
    expect(config.data.permissions).toContain('scan:cancel')
  })

  it('保存成功后显示确认', async () => {
    renderPage()

    await screen.findByText('风险复核')
    fireEvent.click(screen.getByRole('button', { name: /保存/ }))

    expect(await screen.findByText(/已保存/)).toBeTruthy()
  })

  it('保存失败展示后端返回的原因（400 消息点名非法权限码）', async () => {
    request.mockImplementation(async ({ method }) => {
      if (method === 'put') {
        throw { response: { status: 400, data: { message: '未知权限点：finding:nope' } } }
      }
      return { data: matrixResponse() }
    })

    renderPage()

    await screen.findByText('风险复核')
    fireEvent.click(screen.getByRole('button', { name: /保存/ }))

    expect(await screen.findByText(/未知权限点：finding:nope/)).toBeTruthy()
  })

  it('矩阵未加载成功时不可保存，避免空数组覆盖掉全部授权', async () => {
    request.mockImplementation(async () => {
      throw { response: { status: 500, data: { message: '权限矩阵加载失败' } } }
    })

    renderPage()

    expect(await screen.findByText('权限矩阵加载失败')).toBeTruthy()
    expect(screen.getByRole('button', { name: /保存/ }).disabled).toBe(true)
  })
})
