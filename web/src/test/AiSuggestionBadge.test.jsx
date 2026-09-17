import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import AiSuggestionBadge from '../components/AiSuggestionBadge'
import api from '../api/client'

vi.mock('../api/client', () => ({
  default: { post: vi.fn() },
}))

describe('AI 误报判定标签', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  /**
   * 这是本组件最重要的一条：失败时**不得出现任何结论性文本**。
   *
   * 修复前它在 catch 里渲染 getMockResult()，会显示"AI 误报分析结果 / 误报概率 75.0%"，
   * 而且 error 状态从未被渲染——用户看到的是一个没有任何错误提示的假结论。
   */
  it('接口失败时保持"无结论"并展示错误，绝不显示编造的误报概率', async () => {
    api.post.mockRejectedValue(new Error('AI 误报分析暂不可用'))

    render(<AiSuggestionBadge findingId={7} />)
    fireEvent.click(screen.getByText('AI 误报分析'))

    await waitFor(() => expect(screen.getByText('AI 分析失败（无结论）')).toBeTruthy())

    expect(screen.queryByText(/疑似误报/)).toBeNull()
    expect(screen.queryByText(/确认有效/)).toBeNull()
    expect(screen.queryByText(/误报概率/)).toBeNull()
  })

  it('成功时展示服务端返回的判定', async () => {
    api.post.mockResolvedValue({
      suggestion: { is_fp: true, fp_probability: 0.62, explanation: '命中规则综合判定' },
    })

    render(<AiSuggestionBadge findingId={7} />)
    fireEvent.click(screen.getByText('AI 误报分析'))

    await waitFor(() => expect(screen.getByText('AI: 疑似误报')).toBeTruthy())
    expect(api.post).toHaveBeenCalledWith('/ai/findings/7/suggestion')
  })
})
