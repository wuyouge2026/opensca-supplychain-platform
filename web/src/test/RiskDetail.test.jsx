import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import RiskDetail from '../pages/RiskDetail'
import request from '../sdk/request'

// 为什么要单测这几个按钮：它们是风险处置的第一入口，出过两次事故——
//   1. 快捷按钮调用了**未定义的处理函数**（`handleSubmit`，真正可用的是 `handleReview`），
//      点击无任何反应，请求都不会发出；
//   2. 弹窗按钮写成裸绑定 `onClick={handleReview}`，React 把 SyntheticEvent 当第一个实参
//      传进去，事件对象里挂着 DOM 节点与 React fiber（互相引用），被塞进请求体后
//      `JSON.stringify` 抛 “Converting circular structure to JSON ... __reactFiber ... closes
//      the circle”，界面上只弹一句天书，复核根本提交不上去。
// 所以这里的契约是：**两条入口都必须发出结构化、可序列化、status 为字符串的请求体**。
// 注意 fireEvent.click 传的就是真实事件对象，因此旧写法必然会让下面的用例失败。
vi.mock('../sdk/request', () => ({
  default: { get: vi.fn(), post: vi.fn() },
}))

vi.mock('../api/client', () => ({
  // 权限模型（Task 7）：页面通过 usePermissions() 拉 /auth/me 的动作权限，
  // 未加载完成时按钮按 fail-closed 隐藏。本文件只验证按钮的行为契约，
  // 因此这里直接给出复核/复测权限；权限对显隐的用例见 permissions.test.jsx。
  fetchCurrentUser: vi.fn(() => Promise.resolve({
    permissions: ['finding:review', 'finding:retest'],
  })),
  createRemediationDraft: vi.fn(),
  getRemediationStatus: vi.fn(() => Promise.resolve({ available: false, checked: true })),
  updateFindingVex: vi.fn(),
}))

vi.mock('../components/AiSuggestionBadge', () => ({ default: () => null }))

const LONG_TITLE = '[OSV-Scanner] nanoid (Nano ID) before 5.1.6 contains an infinite loop in the customAlphabet and customRandom functions. When these functions are configured with a size of 0, the internal generation loop never terminates.'

const FINDING = {
  id: 555,
  title: LONG_TITLE,
  severity: 'high',
  componentName: 'nanoid',
  componentVersion: '3.3.12',
  status: 'OPEN',
  scanTaskId: 38,
  createdAt: '2026-09-21T10:43:00Z',
  rawJson: {},
}

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/risks/555']}>
      <Routes>
        <Route path="/risks/:riskId" element={<RiskDetail />} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('风险详情 · 快捷处置按钮', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    request.get.mockResolvedValue({ data: FINDING })
    request.post.mockResolvedValue({ data: { ...FINDING, status: 'CONFIRMED' } })
  })

  it('点「确认漏洞」真的提交复核（status=CONFIRMED）', async () => {
    renderPage()
    fireEvent.click(await screen.findByLabelText('confirm-finding'))

    await waitFor(() => expect(request.post).toHaveBeenCalledTimes(1))
    const [url, body] = request.post.mock.calls[0]
    expect(url).toBe('/findings/555/review')
    expect(body.status).toBe('CONFIRMED')
  })

  it('点「标记误报」真的提交复核（status=FALSE_POSITIVE）', async () => {
    renderPage()
    fireEvent.click(await screen.findByLabelText('mark-false-positive'))

    await waitFor(() => expect(request.post).toHaveBeenCalledTimes(1))
    const [url, body] = request.post.mock.calls[0]
    expect(url).toBe('/findings/555/review')
    expect(body.status).toBe('FALSE_POSITIVE')
  })

  it('超长标题下两个快捷按钮仍然渲染出来', async () => {
    renderPage()
    expect(await screen.findByLabelText('confirm-finding')).toBeTruthy()
    expect(screen.getByLabelText('mark-false-positive')).toBeTruthy()
  })
})

describe('风险详情 · 执行操作卡片（提交复核 / 发起复测）', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    request.get.mockResolvedValue({ data: FINDING })
    request.post.mockResolvedValue({ data: { ...FINDING, status: 'CONFIRMED' } })
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('点弹窗「提交复核」发出的 status 必须是下拉框选中的字符串，不是点击事件', async () => {
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: '提交复核' }))

    await waitFor(() => expect(request.post).toHaveBeenCalledTimes(1))
    const [url, body] = request.post.mock.calls[0]
    expect(url).toBe('/findings/555/review')
    expect(typeof body.status).toBe('string')
    expect(body.status).toBe('CONFIRMED')
    expect(typeof body.comment).toBe('string')
    expect(typeof body.reviewer).toBe('string')
    // 真正的护栏：请求体必须能序列化。把事件对象塞进来就会在这里因 React fiber 环而炸。
    expect(() => JSON.stringify(body)).not.toThrow()
  })

  it('点弹窗「提交复核」在请求体里不得出现 DOM 节点或 React 内部字段', async () => {
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: '提交复核' }))

    await waitFor(() => expect(request.post).toHaveBeenCalledTimes(1))
    const serialized = JSON.stringify(request.post.mock.calls[0][1])
    expect(serialized).not.toMatch(/__reactFiber|stateNode|nativeEvent|HTMLButtonElement/)
  })

  it('点「发起复测」提交到 /findings/555/retest，请求体可序列化且不带事件对象', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: '发起复测' }))

    await waitFor(() => expect(request.post).toHaveBeenCalledTimes(1))
    const [url, body] = request.post.mock.calls[0]
    expect(url).toBe('/findings/555/retest')
    expect(body.scanTaskId).toBeNull()
    expect(typeof body.comment).toBe('string')
    expect(() => JSON.stringify(body)).not.toThrow()
  })

  it('「发起复测」确认框点取消时不发请求', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(false)
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: '发起复测' }))

    await waitFor(() => expect(request.get).toHaveBeenCalled())
    expect(request.post).not.toHaveBeenCalled()
  })

  it('复测完成后展示结论的中文标签，而不是只显示生命周期状态', async () => {
    request.get.mockResolvedValue({
      data: {
        ...FINDING,
        retests: [{
          id: 4,
          status: 'DONE',
          result: 'FIXED',
          comment: '复测完成：任务 #99 未再检出该问题，已标记为已修复',
          createdAt: '2026-09-24T03:30:00Z',
        }],
      },
    })
    renderPage()

    expect(await screen.findByText(/复测结论：已修复/)).toBeTruthy()
  })

  // P0-3 引入的第三类结论：引擎未覆盖时不能断言已修复，界面必须把 INCONCLUSIVE
  // 显示成人话，且不能与「已修复」混淆（原始枚举值对用户不可读）。
  it('复测结论 INCONCLUSIVE 显示为「无法判定（引擎未覆盖）」', async () => {
    request.get.mockResolvedValue({
      data: {
        ...FINDING,
        retests: [{
          id: 5,
          status: 'DONE',
          result: 'INCONCLUSIVE',
          comment: '复测未覆盖：引擎「code_clone」本次未运行，无法判定已修复',
          createdAt: '2026-12-15T03:30:00Z',
        }],
      },
    })
    renderPage()

    expect(await screen.findByText(/无法判定（引擎未覆盖）/)).toBeTruthy()
    expect(screen.queryByText(/INCONCLUSIVE/)).toBeFalsy()
  })
})