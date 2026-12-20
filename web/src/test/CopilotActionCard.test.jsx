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

/**
 * 批次②③动作（报告/扫描/建档/修复建议）的提案：与 /chat 契约同形，
 * 都下发一句人类可读的 summary，targetCount 恒为 1，preview 是字段行而非 finding 行。
 */
function newActionProposal(overrides = {}) {
  return {
    proposalId: 'p-customer',
    actionId: 'customer.create',
    actionName: '创建客户',
    targetCount: 1,
    summary: '将创建客户「星海科技」（编号 CUST-001）。',
    preview: [{ name: '星海科技', code: 'CUST-001' }],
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

  it('后端 expired=true 时渲染灰态：按钮禁用并提示重新发起', () => {
    // 后端 pending 列表对灰态窗口内的过期条目显式下发 expired=true；后端字段优先于本地时钟判定
    // （两端时钟漂移时以库为准），前端据此渲染灰态而不是把卡当成可确认的正常卡。
    render(<CopilotActionCard proposal={proposal({ expired: true })} />)

    const confirm = screen.getByLabelText('copilot-action-confirm')
    expect(confirm).toBeDisabled()
    expect(screen.getByLabelText('copilot-action-cancel')).toBeDisabled()
    expect(screen.getByText('已过期（有效期 10 分钟），请重新发起提案')).toBeTruthy()

    fireEvent.click(confirm)
    expect(confirmCopilotAction).not.toHaveBeenCalled()
  })

  it('后端 expired=false 不触发灰态文案', () => {
    render(<CopilotActionCard proposal={proposal({ expired: false })} />)

    expect(screen.getByLabelText('copilot-action-confirm')).not.toBeDisabled()
    expect(screen.queryByText('已过期（有效期 10 分钟），请重新发起提案')).toBeNull()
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

  // ── 批次②③动作（生成报告/发起扫描/建档/修复建议）──────────
  // 这一族动作的预览行没有 findingId，且都靠后端下发的 summary 说明「要做什么」。
  // 卡片不显示 summary 时，用户只看到动作名与一个确认按钮，却在点下去后真的写库。

  it('批次②③动作展示后端下发的 summary', () => {
    render(<CopilotActionCard proposal={newActionProposal()} />)

    expect(screen.getByTestId('copilot-action-summary').textContent).toBe(
      '将创建客户「星海科技」（编号 CUST-001）。',
    )
  })

  it('复核动作没有 summary 时不渲染摘要行', () => {
    render(<CopilotActionCard proposal={proposal()} />)

    expect(screen.queryByTestId('copilot-action-summary')).toBeNull()
  })

  it('建档预览行显示名称与编号，而不是空白项目符号', () => {
    render(<CopilotActionCard proposal={newActionProposal()} />)

    const rows = screen.getAllByTestId('copilot-action-preview-item')
    expect(rows).toHaveLength(1)
    expect(rows[0].textContent).toContain('名称：星海科技')
    expect(rows[0].textContent).toContain('编号：CUST-001')
  })

  it('非复核动作不说「上限 5」，执行后也不说「标记为该状态」', async () => {
    confirmCopilotAction.mockResolvedValue({ executed: true, targetCount: 1, results: [] })

    render(<CopilotActionCard proposal={newActionProposal()} />)
    expect(screen.getByText('本次执行 1 项')).toBeTruthy()
    expect(screen.queryByText(/上限 5/)).toBeNull()

    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))

    await waitFor(() => expect(screen.getByText('已执行：创建客户（1 项）')).toBeTruthy())
    expect(screen.queryByText(/上限 5/)).toBeNull()
    expect(screen.queryByText(/标记为该状态/)).toBeNull()
  })

  it('复核动作的条数与结果文案保持原文案（回归保护）', async () => {
    confirmCopilotAction.mockResolvedValue({ executed: true, targetCount: 3, results: [] })

    render(<CopilotActionCard proposal={proposal()} />)
    expect(screen.getByText('影响 3 条（上限 5）')).toBeTruthy()

    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))
    await waitFor(() => expect(screen.getByText('已执行：3 条风险已标记为该状态')).toBeTruthy())
  })

  it('报告/扫描/项目/资产的预览行按字段名展示，空值不占位', () => {
    const cases = [
      {
        actionId: 'report.generate',
        actionName: '生成报告',
        summary: '将基于项目「支付平台」最近一次已完成的扫描生成 HTML/JSON 标准报告。',
        preview: [{ projectId: 7, reportType: 'standard', formats: ['html', 'json'] }],
        expected: ['项目：#7', '报告类型：standard', '格式：html、json'],
        absent: [],
      },
      {
        actionId: 'scan.create.repo',
        actionName: '发起仓库扫描',
        summary: '将对项目「支付平台」发起仓库扫描（https://git.example.com/a.git，分支 main）。',
        preview: [{
          projectId: 7,
          repoUrl: 'https://git.example.com/a.git',
          repoBranch: 'main',
          preview: false,
        }],
        expected: ['仓库：https://git.example.com/a.git', '分支：main', '预览：否'],
        absent: [],
      },
      {
        actionId: 'scan.cancel',
        actionName: '取消扫描',
        summary: '将取消项目「支付平台」的扫描任务 #88（当前状态 RUNNING）。',
        preview: [{ scanTaskId: 88, status: 'RUNNING', projectName: '支付平台' }],
        expected: ['扫描任务：#88', '状态：RUNNING', '项目：支付平台'],
        absent: [],
      },
      {
        actionId: 'project.create',
        actionName: '创建项目',
        summary: '将创建项目「新项目」并挂到客户「星海科技」下。',
        // code 为空：不能渲染成「编号：」这种空值占位
        preview: [{ name: '新项目', code: '', customerId: 3, customerName: '星海科技' }],
        expected: ['名称：新项目', '客户ID：#3', '客户：星海科技'],
        absent: ['编号'],
      },
      {
        actionId: 'asset.create',
        actionName: '创建资产',
        summary: '将在项目「支付平台」下创建资产「lodash@4.17.21」。',
        preview: [{ projectId: 7, name: 'lodash', version: '4.17.21' }],
        expected: ['名称：lodash', '版本：4.17.21'],
        absent: [],
      },
    ]

    for (const item of cases) {
      const view = render(<CopilotActionCard proposal={newActionProposal({
        proposalId: `p-${item.actionId}`,
        actionId: item.actionId,
        actionName: item.actionName,
        summary: item.summary,
        preview: item.preview,
      })} />)
      const rows = screen.getAllByTestId('copilot-action-preview-item')
      expect(rows).toHaveLength(1)
      for (const text of item.expected) expect(rows[0].textContent).toContain(text)
      for (const text of item.absent) expect(rows[0].textContent).not.toContain(text)
      view.unmount()
    }
  })

  it('修复建议沿用 finding 形状预览行，纯字符串行原样展示', () => {
    render(<CopilotActionCard proposal={newActionProposal({
      actionId: 'remediation.generate',
      actionName: '生成修复建议草稿',
      summary: '将为风险「原型污染漏洞」（#11）生成 AI 修复建议草稿。',
      preview: [
        { findingId: 11, title: '原型污染漏洞', severity: 'high' },
        '人工确认后进入草稿箱',
      ],
    })} />)

    // finding 形状仍是「严重级别 组件 标题」；文本归一化后不应出现空占位
    expect(screen.getByText('high 原型污染漏洞')).toBeTruthy()
    expect(screen.getByText('人工确认后进入草稿箱')).toBeTruthy()
    expect(screen.getAllByTestId('copilot-action-preview-item')).toHaveLength(2)
  })

  // ── 阶段编排三动作（stage.transition / evidence.add / exception.create）──────
  // preview 与 /chat 契约同形：字段行（无 findingId），字段名靠 PREVIEW_FIELD_LABELS
  // 出中文。断言「中文标签出现、裸英文键名不出现」——这是本批唯一的生产改动面。

  /** 阶段编排三动作的字段行提案（previewRow 与 CopilotActionService 三个 propose 的冻结形状一致；
   *  exception 行里的 reason/compensation 是简报标签表的回归钉子——后端当前只冻结不下发）。 */
  function stageActionProposal(overrides = {}) {
    return {
      proposalId: 'p-stage',
      actionId: 'stage.transition',
      actionName: '阶段流转',
      targetCount: 1,
      summary: '将把项目「支付平台」的阶段 3 从 IN_PROGRESS 推进到 COMPLETED。',
      preview: [{
        projectId: 7,
        stageNo: 3,
        fromStatus: 'IN_PROGRESS',
        status: 'COMPLETED',
        owner: '李四',
        note: '完成评估报告归档',
      }],
      expiresAt: futureIso(),
      ...overrides,
    }
  }

  it('阶段流转卡预览行显示阶段与目标状态中文标签，不说「上限 5」', () => {
    render(<CopilotActionCard proposal={stageActionProposal()} />)

    const rows = screen.getAllByTestId('copilot-action-preview-item')
    expect(rows).toHaveLength(1)
    expect(rows[0].textContent).toContain('项目：#7')
    expect(rows[0].textContent).toContain('阶段：3')
    expect(rows[0].textContent).toContain('当前状态：IN_PROGRESS')
    // status 保留既有「状态」标签（scan.cancel 契约不破）；目标语义由前一段「当前状态」对照得出
    expect(rows[0].textContent).toContain('状态：COMPLETED')
    expect(rows[0].textContent).toContain('负责人：李四')
    expect(rows[0].textContent).toContain('备注：完成评估报告归档')
    expect(rows[0].textContent).not.toContain('stageNo')
    expect(rows[0].textContent).not.toContain('fromStatus')
    // 阶段流转是单目标非 finding 动作：条数语义必须走「本次执行 N 项」
    expect(screen.getByText('本次执行 1 项')).toBeTruthy()
    expect(screen.queryByText(/上限 5/)).toBeNull()
  })

  it('登记阶段证据卡预览行区分链接与附件对象键的中文标签', () => {
    const linkView = render(<CopilotActionCard proposal={stageActionProposal({
      proposalId: 'p-evidence-link',
      actionId: 'evidence.add',
      actionName: '登记阶段证据',
      summary: '将为项目「支付平台」的阶段 3 登记证据（链接：https://owasp.org/ASVS）。',
      preview: [{ projectId: 7, stageNo: 3, kind: 'link', linkUrl: 'https://owasp.org/ASVS', description: 'ASVS 清单' }],
    })} />)
    let rows = screen.getAllByTestId('copilot-action-preview-item')
    expect(rows).toHaveLength(1)
    expect(rows[0].textContent).toContain('阶段：3')
    expect(rows[0].textContent).toContain('证据类型：link')
    expect(rows[0].textContent).toContain('链接：https://owasp.org/ASVS')
    expect(rows[0].textContent).toContain('描述：ASVS 清单')
    expect(rows[0].textContent).not.toContain('linkUrl')
    linkView.unmount()

    const fileView = render(<CopilotActionCard proposal={stageActionProposal({
      proposalId: 'p-evidence-file',
      actionId: 'evidence.add',
      actionName: '登记阶段证据',
      summary: '将为项目「支付平台」的阶段 3 登记证据（文件：uploads/42/pentest-report.pdf）。',
      preview: [{ projectId: 7, stageNo: 3, kind: 'file', objectKey: 'uploads/42/pentest-report.pdf' }],
    })} />)
    rows = screen.getAllByTestId('copilot-action-preview-item')
    expect(rows[0].textContent).toContain('附件对象键：uploads/42/pentest-report.pdf')
    expect(rows[0].textContent).not.toContain('objectKey')
    expect(screen.queryByText(/上限 5/)).toBeNull()
    fileView.unmount()
  })

  it('起草例外审批卡预览行显示风险级别/审批人/有效期中文标签', () => {
    render(<CopilotActionCard proposal={stageActionProposal({
      proposalId: 'p-exception',
      actionId: 'exception.create',
      actionName: '起草例外审批',
      summary: '将为项目「支付平台」起草例外审批（high，有效期至 2026-12-31）：例外只豁免阶段门禁，不改变风险事实，须管理员确认生效。',
      // reason/compensation 后端当前只冻结不下发（CopilotActionService.proposeExceptionCreate）：
      // 这两项是简报标签表的回归钉子，后端补下发票出时不得回退成裸键名。
      preview: [{
        projectId: 7,
        riskLevel: 'high',
        reason: '修复影响发版窗口，接受该风险',
        compensation: 'WAF 已加规则 + 每日人工巡检',
        validUntil: '2026-12-31',
        approver: '张三',
      }],
    })} />)

    const rows = screen.getAllByTestId('copilot-action-preview-item')
    expect(rows).toHaveLength(1)
    expect(rows[0].textContent).toContain('风险级别：high')
    expect(rows[0].textContent).toContain('原因：修复影响发版窗口，接受该风险')
    expect(rows[0].textContent).toContain('补偿措施：WAF 已加规则 + 每日人工巡检')
    expect(rows[0].textContent).toContain('审批人：张三')
    expect(rows[0].textContent).toContain('有效期至：2026-12-31')
    expect(rows[0].textContent).not.toContain('riskLevel')
    expect(rows[0].textContent).not.toContain('validUntil')
    expect(screen.queryByText(/上限 5/)).toBeNull()
  })

  it('例外卡带 findingId 的预览行按中文标签显示，不被 finding 形状早返回吞掉', () => {
    // exception.create 的 preview 行带 findingId（关联的具体风险）但没有 severity/title：
    // finding 分支早返回会把整行吞成空串。收紧条件后落到通用渲染，字段出中文标签。
    render(<CopilotActionCard proposal={stageActionProposal({
      proposalId: 'p-exception-finding',
      actionId: 'exception.create',
      actionName: '起草例外审批',
      summary: '将为风险「原型污染漏洞」（#6）起草例外审批（high，有效期至 2026-02-28）。',
      preview: [{
        findingId: 6,
        projectId: 7,
        riskLevel: 'high',
        validUntil: '2026-02-28',
      }],
    })} />)

    const rows = screen.getAllByTestId('copilot-action-preview-item')
    expect(rows).toHaveLength(1)
    expect(rows[0].textContent).toContain('关联发现：#6')
    expect(rows[0].textContent).toContain('风险级别：high')
    expect(rows[0].textContent).toContain('有效期至：2026-02-28')
    expect(rows[0].textContent).not.toContain('findingId')
    expect(rows[0].textContent).not.toContain('riskLevel')
    expect(rows[0].textContent).not.toContain('validUntil')
  })

  it('撤销例外审批卡预览行显示例外/项目中文标签，不落裸键名', () => {
    // exception.revoke（2026-12-20 收尾批）：preview 行 {projectId, exceptionId, riskLevel,
    // validUntil}——exceptionId 走 PREVIEW_FIELD_LABELS 的「例外」标签，id 形态渲染成 #88。
    render(<CopilotActionCard proposal={stageActionProposal({
      proposalId: 'p-exception-revoke',
      actionId: 'exception.revoke',
      actionName: '撤销例外审批',
      summary: '将为项目「支付平台」撤销例外审批 #88（high，有效期至 2026-02-28）：撤销后闭环阶段门禁立即恢复拦截。须管理员确认生效。',
      preview: [{
        projectId: 7,
        exceptionId: 88,
        riskLevel: 'high',
        validUntil: '2026-02-28',
      }],
    })} />)

    const rows = screen.getAllByTestId('copilot-action-preview-item')
    expect(rows).toHaveLength(1)
    expect(rows[0].textContent).toContain('项目：#7')
    expect(rows[0].textContent).toContain('例外：#88')
    expect(rows[0].textContent).toContain('风险级别：high')
    expect(rows[0].textContent).toContain('有效期至：2026-02-28')
    expect(rows[0].textContent).not.toContain('exceptionId')
    expect(rows[0].textContent).not.toContain('projectId')
    expect(rows[0].textContent).not.toContain('validUntil')
  })

  it('阶段流转卡不说「动作：标记为」（status 是目标状态且已在预览行显示）', () => {
    // stage.transition 的 frozen status 是目标状态（如 COMPLETED），reviewStatusLabel 会原样
    // 透出成「标记为「COMPLETED」」——语义错；该行只在 finding 动作时渲染。
    // status 下发形态与 pending() 对齐（frozen 状态原样进响应，finding 卡靠它显示）。
    render(<CopilotActionCard proposal={stageActionProposal({
      proposalId: 'p-stage-actline',
      status: 'COMPLETED',
      preview: [{
        projectId: 7,
        stageNo: 3,
        fromStatus: 'IN_PROGRESS',
        status: 'COMPLETED',
        owner: '李四',
      }],
    })} />)

    expect(screen.queryByText(/^动作：标记为/)).toBeNull()
    // 目标状态仍要能核对：预览行「状态：COMPLETED」承担
    const rows = screen.getAllByTestId('copilot-action-preview-item')
    expect(rows[0].textContent).toContain('状态：COMPLETED')
  })

  it('COMPLETED 门禁预检失败的预览行按中文标签透出门禁详情', () => {
    render(<CopilotActionCard proposal={stageActionProposal({
      proposalId: 'p-gate',
      preview: [{ projectId: 7, stageNo: 3, fromStatus: 'IN_PROGRESS', status: 'COMPLETED', gate: 'FAILED', gateMessage: '门禁预检未过（确认执行会被拦截），未满足：「阶段证据数量不足」' }],
    })} />)

    const rows = screen.getAllByTestId('copilot-action-preview-item')
    expect(rows[0].textContent).toContain('门禁详情：门禁预检未过（确认执行会被拦截），未满足：「阶段证据数量不足」')
    expect(rows[0].textContent).not.toContain('gateMessage')
  })

  it('阶段流转确认遇门禁 409：错误文案透出且卡片锁定', async () => {
    const error = new Error('阶段流转提案未执行（阶段状态未改变，可撤回后重新发起）：阶段 3 准出条件未通过：证据数量不足')
    error.status = 409
    confirmCopilotAction.mockRejectedValue(error)

    render(<CopilotActionCard proposal={stageActionProposal()} />)
    fireEvent.click(screen.getByLabelText('copilot-action-confirm'))

    await waitFor(() => expect(screen.getByText(/阶段流转提案未执行（阶段状态未改变，可撤回后重新发起）/)).toBeTruthy())
    expect(screen.getByLabelText('copilot-action-confirm')).toBeDisabled()
    expect(screen.getByLabelText('copilot-action-cancel')).toBeDisabled()
  })
})
