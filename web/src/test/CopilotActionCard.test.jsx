import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import CopilotDrawer, { CopilotActionCard } from '../components/CopilotDrawer'
import {
  cancelCopilotAction,
  confirmCopilotAction,
  copilotChat,
  getCopilotStatus,
  listCopilotActions,
} from '../api/client'

// 只替换会发请求的函数；buildCopilotChatPayload 等纯函数保留真实实现。
vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getCopilotStatus: vi.fn(),
    copilotChat: vi.fn(),
    confirmCopilotAction: vi.fn(),
    cancelCopilotAction: vi.fn(),
    listCopilotActions: vi.fn(),
  }
})

const futureIso = (ms = 9 * 60 * 1000) => new Date(Date.now() + ms).toISOString()

/** 与 /chat 的 proposedAction 契约一致（spring-api CopilotActionService.propose）。 */
function proposal(overrides = {}) {
  return {
    proposalId: 'p-1',
    actionId: 'finding.review',
    actionName: '风险复核',
    targetCount: 3,
    projectName: '支付平台',
    status: 'FIXED',
    comment: '升级到 2.17.1',
    preview: [
      { findingId: 11, title: '原型污染漏洞', severity: 'high', componentName: 'lodash' },
      { findingId: 12, title: 'SSRF 漏洞', severity: 'medium', componentName: 'axios' },
      { findingId: 13, title: '反序列化漏洞', severity: 'critical', componentName: 'jackson-databind' },
    ],
    expiresAt: futureIso(),
    ...overrides,
  }
}

describe('Copilot 动作确认卡片', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    // 打开抽屉会拉一次待确认提案；没有显式声明的用例默认「没有待确认提案」。
    listCopilotActions.mockResolvedValue([])
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('提案渲染为确认卡片并逐条列出影响项', () => {
    render(<CopilotActionCard proposal={proposal()} />)

    expect(screen.getByText('⚠ 将要执行：风险复核')).toBeTruthy()
    expect(screen.getByText('影响 3 条（上限 5）')).toBeTruthy()
    // 只给条数不够：人要能逐条核对到底会改哪几条
    expect(screen.getAllByTestId('copilot-action-preview-item')).toHaveLength(3)
    expect(screen.getByText('high lodash 原型污染漏洞')).toBeTruthy()
    expect(screen.getByText('medium axios SSRF 漏洞')).toBeTruthy()
    expect(screen.getByText('critical jackson-databind 反序列化漏洞')).toBeTruthy()
  })

  it('标题写「将要执行」而不是「已完成」', () => {
    render(<CopilotActionCard proposal={proposal()} />)

    expect(screen.getByText(/将要执行/)).toBeTruthy()
    expect(screen.queryByText(/已完成/)).toBeNull()
    expect(screen.queryByText(/已执行/)).toBeNull()
    // 有效期只用轻量相对提示，不做倒计时
    expect(screen.getByText('9 分钟后失效')).toBeTruthy()
  })

  it('卡片写明目标状态、项目名与备注（否则用户不知道改成什么）', () => {
    render(<CopilotActionCard proposal={proposal()} />)

    expect(screen.getByText('动作：标记为「已修复」')).toBeTruthy()
    expect(screen.getByText('项目：支付平台')).toBeTruthy()
    expect(screen.getByText('备注：升级到 2.17.1')).toBeTruthy()
    // 目标状态只是补充说明，标题仍然是「将要执行」
    expect(screen.getByText('⚠ 将要执行：风险复核')).toBeTruthy()
  })

  it('复核状态码映射为中文文案', () => {
    const cases = [
      ['CONFIRMED', '已确认'],
      ['FALSE_POSITIVE', '误报'],
      ['FIXED', '已修复'],
      ['WONT_FIX', '不修复'],
    ]
    for (const [code, label] of cases) {
      const view = render(<CopilotActionCard proposal={proposal({ status: code })} />)
      expect(screen.getByText(`动作：标记为「${label}」`)).toBeTruthy()
      view.unmount()
    }
  })

  it('备注为空时不渲染备注行', () => {
    render(<CopilotActionCard proposal={proposal({ comment: '' })} />)

    expect(screen.queryByText(/^备注：/)).toBeNull()
  })

  it('点确认调用接口并显示结果', async () => {
    confirmCopilotAction.mockResolvedValue({ executed: true, targetCount: 3, results: [] })

    render(<CopilotActionCard proposal={proposal()} />)
    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))

    await waitFor(() => expect(confirmCopilotAction).toHaveBeenCalledWith('p-1'))
    await waitFor(() => expect(screen.getByText('已执行：3 条风险已标记为该状态')).toBeTruthy())
    // 结果行替换卡片：不能再点第二次，也不该继续显示“将要执行”
    expect(screen.queryByLabelText('copilot-action-confirm')).toBeNull()
    expect(screen.queryByText('影响 3 条（上限 5）')).toBeNull()
  })

  it('过期态显示失效且确认按钮不可用', () => {
    render(<CopilotActionCard proposal={proposal({ expiresAt: new Date(Date.now() - 60 * 1000).toISOString() })} />)

    expect(screen.getByText('已过期')).toBeTruthy()
    const confirm = screen.getByLabelText('copilot-action-confirm')
    expect(confirm).toBeDisabled()
    expect(screen.getByLabelText('copilot-action-cancel')).toBeDisabled()

    fireEvent.click(confirm)
    expect(confirmCopilotAction).not.toHaveBeenCalled()
  })

  it('取消调用取消接口', async () => {
    cancelCopilotAction.mockResolvedValue(undefined)

    render(<CopilotActionCard proposal={proposal()} />)
    fireEvent.click(screen.getByLabelText('copilot-action-cancel'))

    await waitFor(() => expect(cancelCopilotAction).toHaveBeenCalledWith('p-1'))
    await waitFor(() => expect(screen.getByText(/已取消/)).toBeTruthy())
    expect(confirmCopilotAction).not.toHaveBeenCalled()
  })

  it('确认请求进行中时禁用按钮，双击只发一次请求', async () => {
    let resolveConfirm
    confirmCopilotAction.mockReturnValue(new Promise((resolve) => { resolveConfirm = resolve }))

    render(<CopilotActionCard proposal={proposal()} />)
    const confirm = screen.getByLabelText('copilot-action-confirm')
    fireEvent.click(confirm)
    fireEvent.click(confirm)

    await waitFor(() => expect(confirmCopilotAction).toHaveBeenCalledTimes(1))
    expect(screen.getByLabelText('copilot-action-confirm')).toBeDisabled()
    expect(screen.getByLabelText('copilot-action-cancel')).toBeDisabled()
    expect(screen.getByText(/执行中/)).toBeTruthy()

    resolveConfirm({ executed: true, targetCount: 3, results: [] })
    await waitFor(() => expect(screen.getByText(/已执行：3 条/)).toBeTruthy())
    expect(confirmCopilotAction).toHaveBeenCalledTimes(1)
  })

  it('409 时展示后端消息并让卡片不可再操作', async () => {
    const error = new Error('提案已过期（有效期 10 分钟），不会执行；请重新发起提案')
    error.status = 409
    confirmCopilotAction.mockRejectedValue(error)

    render(<CopilotActionCard proposal={proposal()} />)
    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))

    await waitFor(() => expect(screen.getByText(/提案已过期（有效期 10 分钟），不会执行/)).toBeTruthy())
    expect(screen.getByLabelText('copilot-action-confirm')).toBeDisabled()
    expect(screen.getByLabelText('copilot-action-cancel')).toBeDisabled()
  })

  it('403 时展示消息，卡片保留但按钮禁用', async () => {
    const error = new Error('没有权限执行该动作（需要 finding:review）')
    error.status = 403
    confirmCopilotAction.mockRejectedValue(error)

    render(<CopilotActionCard proposal={proposal()} />)
    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))

    await waitFor(() => expect(screen.getByText(/没有权限执行该动作/)).toBeTruthy())
    expect(screen.getByText('影响 3 条（上限 5）')).toBeTruthy()
    expect(screen.getByLabelText('copilot-action-confirm')).toBeDisabled()
    expect(screen.getByLabelText('copilot-action-cancel')).toBeDisabled()
  })

  it('打开期间过了有效期，再点确认不发请求并显示已过期', async () => {
    const base = new Date('2026-12-13T10:00:00Z').getTime()
    const nowSpy = vi.spyOn(Date, 'now').mockReturnValue(base)

    render(<CopilotActionCard proposal={proposal({ expiresAt: new Date(base + 60 * 1000).toISOString() })} />)
    expect(screen.getByText('1 分钟后失效')).toBeTruthy()

    nowSpy.mockReturnValue(base + 120 * 1000)
    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))

    await waitFor(() => expect(screen.getByText('已过期')).toBeTruthy())
    expect(confirmCopilotAction).not.toHaveBeenCalled()
  })

  it('聊天返回 proposedAction 时，卡片挂在对应助手消息上', async () => {
    getCopilotStatus.mockResolvedValue({ available: true, model: 'test-model' })
    copilotChat.mockResolvedValue({
      answer: '已为你准备 3 条风险的「风险复核」提案，请确认后执行。',
      proposedAction: proposal(),
    })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '把这几条标记为已修复' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(screen.getByText('⚠ 将要执行：风险复核')).toBeTruthy())
    expect(screen.getByText('影响 3 条（上限 5）')).toBeTruthy()
    expect(screen.getByText('high lodash 原型污染漏洞')).toBeTruthy()
  })

  // 抽屉关闭会卸载卡片（MUI 不 keepMounted），终态若只存在卡片内部就会丢：
  // 重新打开后“已执行”会退回“将要执行”，用户还能再点一次确认。
  it('确认成功后关闭再打开抽屉，仍显示结果行且不能再次确认', async () => {
    getCopilotStatus.mockResolvedValue({ available: true })
    copilotChat.mockResolvedValue({ answer: '已为你准备提案，请确认后执行。', proposedAction: proposal() })
    confirmCopilotAction.mockResolvedValue({ executed: true, targetCount: 3, results: [] })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '标记为已修复' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))
    await waitFor(() => expect(screen.getByLabelText('copilot-action-confirm')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))
    await waitFor(() => expect(screen.getByText('已执行：3 条风险已标记为该状态')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('copilot-close'))
    // 用助手气泡判断抽屉内容确实被卸载（此时卡片标题早已被结果行替换，不能拿它当证据）
    await waitFor(() => expect(screen.queryByText('已为你准备提案，请确认后执行。')).toBeNull())
    expect(screen.queryByText('已执行：3 条风险已标记为该状态')).toBeNull()
    fireEvent.click(screen.getByLabelText('copilot-open'))

    await waitFor(() => expect(screen.getByText('已执行：3 条风险已标记为该状态')).toBeTruthy())
    expect(screen.queryByLabelText('copilot-action-confirm')).toBeNull()
    expect(confirmCopilotAction).toHaveBeenCalledTimes(1)
  })

  it('409 后关闭再打开抽屉，卡片仍不可操作', async () => {
    const error = new Error('提案当前状态为 EXECUTED，不能重复执行；请重新发起提案')
    error.status = 409
    getCopilotStatus.mockResolvedValue({ available: true })
    copilotChat.mockResolvedValue({ answer: '已为你准备提案，请确认后执行。', proposedAction: proposal() })
    confirmCopilotAction.mockRejectedValue(error)

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '标记为已修复' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))
    await waitFor(() => expect(screen.getByLabelText('copilot-action-confirm')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))
    await waitFor(() => expect(screen.getByText(/提案当前状态为 EXECUTED/)).toBeTruthy())

    fireEvent.click(screen.getByLabelText('copilot-close'))
    await waitFor(() => expect(screen.queryByText(/提案当前状态为 EXECUTED/)).toBeNull())
    fireEvent.click(screen.getByLabelText('copilot-open'))

    await waitFor(() => expect(screen.getByText(/提案当前状态为 EXECUTED/)).toBeTruthy())
    expect(screen.getByLabelText('copilot-action-confirm')).toBeDisabled()
    expect(screen.getByLabelText('copilot-action-cancel')).toBeDisabled()
    expect(confirmCopilotAction).toHaveBeenCalledTimes(1)
  })

  // ── 刷新后恢复待确认提案（Task 8）─────────────────────
  // 刷新页面 / 重开抽屉后，消息只剩 {role, content}，内联卡片随内存消失：
  // 仍未确认的提案必须单独从服务端取回，否则用户再也确认不了也取消不了。

  it('刷新后打开抽屉，服务端返回的待确认提案追加在消息流尾部', async () => {
    getCopilotStatus.mockResolvedValue({ available: true, actionsEnabled: true })
    listCopilotActions.mockResolvedValue([proposal({ proposalId: 'p-restored' })])

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))

    await waitFor(() => expect(screen.getByText('待确认的动作提案（1）')).toBeTruthy())
    // 文案要让用户明白这是「之前发起、还没执行」的遗留项，而不是对本次提问的回答
    expect(screen.getByText(/还没有确认执行的动作/)).toBeTruthy()
    expect(screen.getByText('⚠ 将要执行：风险复核')).toBeTruthy()
    expect(screen.getByText('影响 3 条（上限 5）')).toBeTruthy()
    // 与 /chat 内联卡片同形：项目/动作/备注都能核对
    expect(screen.getByText('项目：支付平台')).toBeTruthy()
    expect(screen.getByText('动作：标记为「已修复」')).toBeTruthy()
    expect(screen.getByText('备注：升级到 2.17.1')).toBeTruthy()
    expect(screen.getAllByTestId('copilot-action-preview-item')).toHaveLength(3)
  })

  it('待确认提案已在对话里内联展示时不重复渲染', async () => {
    getCopilotStatus.mockResolvedValue({ available: true, actionsEnabled: true })
    listCopilotActions.mockResolvedValue([proposal()])
    copilotChat.mockResolvedValue({ answer: '已为你准备提案，请确认后执行。', proposedAction: proposal() })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    // 打开时先按恢复列表渲染一张
    await waitFor(() => expect(screen.getAllByTestId('copilot-action-card')).toHaveLength(1))

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '标记为已修复' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))
    await waitFor(() => expect(screen.getByText('已为你准备提案，请确认后执行。')).toBeTruthy())

    // 同一个 proposalId 只能有一张卡：否则用户会以为有两个待确认动作
    expect(screen.getAllByTestId('copilot-action-card')).toHaveLength(1)
    expect(screen.getAllByText('⚠ 将要执行：风险复核')).toHaveLength(1)
    expect(screen.queryByText(/待确认的动作提案/)).toBeNull()
  })

  // 恢复的卡片与内联卡片一样，终态要「看得见」。以前它在同一批 setState 里既写终态又被移出
  // 列表，组件在渲染结果行之前就卸载了——点「确认执行」和点「取消」都只看到卡片消失，
  // 用户无法判断到底哪一个发生了。
  it('刷新恢复的卡片确认后显示结果行，重开抽屉由服务端列表清空', async () => {
    getCopilotStatus.mockResolvedValue({ available: true, actionsEnabled: true })
    listCopilotActions.mockResolvedValueOnce([proposal()]).mockResolvedValue([])
    confirmCopilotAction.mockResolvedValue({ executed: true, targetCount: 3, results: [] })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(screen.getByTestId('copilot-action-card')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))
    await waitFor(() => expect(confirmCopilotAction).toHaveBeenCalledWith('p-1'))

    // 结果行留在原地，按钮消失：用户必须能看到「这次点击生效了」
    await waitFor(() => expect(screen.getByTestId('copilot-action-result')).toBeTruthy())
    expect(screen.getByText('已执行：3 条风险已标记为该状态')).toBeTruthy()
    expect(screen.queryByLabelText('copilot-action-confirm')).toBeNull()
    expect(screen.queryByLabelText('copilot-action-cancel')).toBeNull()

    fireEvent.click(screen.getByLabelText('copilot-close'))
    fireEvent.click(screen.getByLabelText('copilot-open'))
    // 重开抽屉重新取一次；服务端不再返回该提案，本地结果行随之消失
    await waitFor(() => expect(listCopilotActions).toHaveBeenCalledTimes(2))
    await waitFor(() => expect(screen.queryByTestId('copilot-action-result')).toBeNull())
    expect(confirmCopilotAction).toHaveBeenCalledTimes(1)
  })

  it('刷新恢复的卡片取消后显示已取消，重开抽屉后清空', async () => {
    getCopilotStatus.mockResolvedValue({ available: true, actionsEnabled: true })
    listCopilotActions.mockResolvedValueOnce([proposal()]).mockResolvedValue([])
    cancelCopilotAction.mockResolvedValue(undefined)

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(screen.getByTestId('copilot-action-card')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('copilot-action-cancel'))
    await waitFor(() => expect(cancelCopilotAction).toHaveBeenCalledWith('p-1'))

    await waitFor(() => expect(screen.getByText('已取消，不会执行此动作。')).toBeTruthy())
    expect(screen.queryByLabelText('copilot-action-confirm')).toBeNull()
    expect(confirmCopilotAction).not.toHaveBeenCalled()

    fireEvent.click(screen.getByLabelText('copilot-close'))
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(listCopilotActions).toHaveBeenCalledTimes(2))
    await waitFor(() => expect(screen.queryByText('已取消，不会执行此动作。')).toBeNull())
  })

  it('拉取待确认提案失败时抽屉照常可用', async () => {
    getCopilotStatus.mockResolvedValue({ available: true, actionsEnabled: true })
    listCopilotActions.mockRejectedValue(new Error('网络错误'))
    copilotChat.mockResolvedValue({ answer: '仍然可以提问' })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(listCopilotActions).toHaveBeenCalled())

    // 列表失败不能阻断对话：输入框、建议提问、发送都还能用
    expect(screen.getByPlaceholderText(/输入问题/)).toBeTruthy()
    expect(screen.queryByText(/待确认的动作提案/)).toBeNull()
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '这个风险怎么修？' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))
    await waitFor(() => expect(screen.getByText('仍然可以提问')).toBeTruthy())
  })

  // 写动作开关关闭时（OPENSCA_COPILOT_ACTIONS_ENABLED=false，出厂已默认 true）：三个动作端点统一 404，
  // 每次打开抽屉都去拉 /actions 等于默认部署固定发一次注定失败的请求。
  it('写动作关闭时不去取待确认提案（默认部署不会每次开抽屉都 404）', async () => {
    getCopilotStatus.mockResolvedValue({ available: true, actionsEnabled: false })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    // 状态已到达（空态已渲染）且开关为关闭：不得再发请求
    await waitFor(() => expect(screen.getByText('可以帮你解答')).toBeTruthy())
    expect(listCopilotActions).not.toHaveBeenCalled()
  })

  it('写动作开启时才取待确认提案', async () => {
    getCopilotStatus.mockResolvedValue({ available: true, actionsEnabled: true })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))

    await waitFor(() => expect(listCopilotActions).toHaveBeenCalledTimes(1))
    // 列表为空时不渲染附加区块，空态布局不受影响
    expect(screen.queryByText(/待确认的动作提案/)).toBeNull()
    expect(screen.getByText('可以帮你解答')).toBeTruthy()
  })
})
