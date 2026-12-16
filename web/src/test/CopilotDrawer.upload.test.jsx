import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { afterEach, describe, expect, it, vi, beforeEach } from 'vitest'
import CopilotDrawer from '../components/CopilotDrawer'
import {
  copilotChat,
  getCopilotStatus,
  listCopilotConversations,
  streamCopilotChat,
  streamCopilotChatUpload,
} from '../api/client'

/**
 * 抽屉附件通道的 UI 契约：
 * - 附件按钮打开文件选择器；选中文件渲染可移除 chip（名称 + 大小）；
 * - 带 chip 时发送走 multipart 上传，用户气泡带 📎 文件名；
 * - 超限文件在客户端被拒绝（可读错误、不发请求）；
 * - 移除 chip 后恢复纯文字发送路径。
 */

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getCopilotStatus: vi.fn(),
    copilotChat: vi.fn(),
    streamCopilotChat: vi.fn(),
    streamCopilotChatUpload: vi.fn(),
    listCopilotConversations: vi.fn(),
  }
})

function makeFile(name = 'app.zip', size = 8 * 1024 * 1024, type = 'application/zip') {
  const file = new File([new ArrayBuffer(8)], name, { type })
  Object.defineProperty(file, 'size', { value: size })
  return file
}

/** 给隐藏 input 直塞文件（jsdom 没有 OS 文件选择对话框）。 */
function pickFile(file) {
  const input = document.querySelector('input[data-testid="copilot-attachment-input"]')
  expect(input).toBeTruthy()
  fireEvent.change(input, { target: { files: [file] } })
}

describe('CopilotDrawer · 附件通道', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getCopilotStatus.mockResolvedValue({ available: true, model: 'test-model' })
    listCopilotConversations.mockResolvedValue([])
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('选中文件后渲染chip（名称+大小）并可移除', async () => {
    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    expect(screen.queryByTestId('copilot-attachment-chip')).toBeNull()
    pickFile(makeFile('scanner-output.zip', 2.5 * 1024 * 1024))

    const chip = await waitFor(() => screen.getByTestId('copilot-attachment-chip'))
    expect(chip.textContent).toContain('scanner-output.zip')
    expect(chip.textContent).toContain('2.5 MB')

    fireEvent.click(screen.getByTestId('copilot-attachment-chip').querySelector('.MuiChip-deleteIcon')
      ?.closest('svg')?.parentElement || screen.getByTestId('copilot-attachment-chip'))
    // 用 chip 的删除图标区域直接触发 onDelete：MUI Chip 的 onDelete 由 deleteIcon 承载
    const deleteIcon = document.querySelector('[data-testid="copilot-attachment-chip"] .MuiChip-deleteIcon')
    if (deleteIcon) {
      fireEvent.click(deleteIcon)
    }
    await waitFor(() => expect(screen.queryByTestId('copilot-attachment-chip')).toBeNull())
  })

  it('带附件发送走multipart：用户气泡带📎文件名，done后渲染assistant回答', async () => {
    streamCopilotChatUpload.mockImplementation(async (file, payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '已收到制品，可以为它发起扫描提案。', final: true })
      onEvent({ kind: 'done', conversationId: 7, attachment: { fileName: 'app.zip', size: 8388608, objectKey: 'uploads/x/app.zip' } })
      return { ok: true }
    })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    pickFile(makeFile('app.zip'))
    await waitFor(() => expect(screen.getByTestId('copilot-attachment-chip')).toBeTruthy())

    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(streamCopilotChatUpload).toHaveBeenCalledTimes(1))
    const [file, payload] = streamCopilotChatUpload.mock.calls[0]
    expect(file.name).toBe('app.zip')
    expect(payload.question).toBe('')
    expect(streamCopilotChat).not.toHaveBeenCalled()

    // 用户气泡带 📎 文件名（纯附件消息的占位正文）
    await waitFor(() => expect(screen.getByTestId('copilot-message-attachment-0')).toBeTruthy())
    expect(screen.getByTestId('copilot-message-attachment-0').textContent).toContain('app.zip')
    await waitFor(() => expect(screen.getByText(/已收到制品/)).toBeTruthy())
    expect(screen.queryByTestId('copilot-attachment-chip')).toBeNull()
  })

  it('超限文件被客户端拒绝：显示可读错误且不发请求', async () => {
    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    pickFile(makeFile('huge.zip', 250 * 1024 * 1024))

    // 错误 Alert 显示可读文案（页面上还有 info Alert，按内容挑那条带 200MB 的）；
    // Tooltip 也带「≤200MB」，因此必须锁定 Alert 而不是全文匹配
    await waitFor(() => {
      const alerts = [...document.querySelectorAll('[role="alert"]')]
      const errorAlert = alerts.find((node) => node.textContent.includes('200MB'))
      expect(errorAlert?.textContent).toContain('250.0 MB')
    })
    expect(screen.queryByTestId('copilot-attachment-chip')).toBeNull()
    expect(streamCopilotChatUpload).not.toHaveBeenCalled()
  })

  it('文字+附件一起发送时meta带问题文本', async () => {
    streamCopilotChatUpload.mockImplementation(async (_file, _payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '好的。', final: true })
      onEvent({ kind: 'done', conversationId: 8 })
      return { ok: true }
    })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    pickFile(makeFile('a.jar', 1024 * 1024))
    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '扫一下这个 jar' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(streamCopilotChatUpload).toHaveBeenCalledTimes(1))
    const [, payload] = streamCopilotChatUpload.mock.calls[0]
    expect(payload.question).toBe('扫一下这个 jar')
  })

  it('无附件发送仍走JSON流（回归保护）', async () => {
    streamCopilotChat.mockImplementation(async (payload, onEvent) => {
      onEvent({ kind: 'answer_delta', text: '纯文字回答。', final: true })
      onEvent({ kind: 'done', conversationId: 9 })
      return { ok: true }
    })

    render(<CopilotDrawer />)
    fireEvent.click(screen.getByLabelText('copilot-open'))
    await waitFor(() => expect(getCopilotStatus).toHaveBeenCalled())

    fireEvent.change(screen.getByPlaceholderText(/输入问题/), { target: { value: '你好' } })
    fireEvent.click(screen.getByLabelText('copilot-send'))

    await waitFor(() => expect(streamCopilotChat).toHaveBeenCalledTimes(1))
    expect(streamCopilotChatUpload).not.toHaveBeenCalled()
    expect(copilotChat).not.toHaveBeenCalled()
    await waitFor(() => expect(screen.getByText('纯文字回答。')).toBeTruthy())
  })
})
