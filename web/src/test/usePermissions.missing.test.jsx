import React from 'react'
import { describe, it, expect, vi, afterEach } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { usePermissions } from '../hooks/usePermissions'

/**
 * 装配错误：`fetchCurrentUser` 缺失（mock 写错 / 模块装错）。
 *
 * 过去这里靠 async + try/catch 把"未定义"吃成一次失败的 Promise，静默隐藏全部受控按钮、
 * 不留任何日志。现在必须告警——否则线上只能看到"按钮都不见了"，无从判断是权限被回收
 * 还是前端装配坏了。
 */

vi.mock('../api/client', () => ({ fetchCurrentUser: undefined }))

function Probe() {
  const { loading, has } = usePermissions()
  return <span data-testid="state">{loading ? 'loading' : 'done'}:{String(has('scan:create'))}</span>
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('usePermissions · fetchCurrentUser 缺失', () => {
  it('告警并按 fail-closed 结束加载（不把页面打挂）', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})

    render(<Probe />)

    expect(await screen.findByText('done:false')).toBeTruthy()
    expect(warn.mock.calls.flat().join(' ')).toContain('fetchCurrentUser')
  })
})
