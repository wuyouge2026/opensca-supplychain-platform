import React from 'react'
import { render, screen, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import ChunkErrorBoundary, { isChunkLoadError } from '../components/ChunkErrorBoundary'

// 部署后旧 bundle 引用已删除的分块 → 动态 import 失败。这属于未捕获渲染错误，
// React 会卸载整棵树，因此必须由错误边界兜住：先自恢复（刷新一次），
// 再退化为可读提示。这里用真实抛错组件验证这三条契约。

const RELOAD_FLAG = 'opensca.chunk-reload-attempted'

function Boom({ error }) {
  throw error
}

describe('ChunkErrorBoundary', () => {
  let reload

  beforeEach(() => {
    window.sessionStorage.clear()
    reload = vi.fn()
    Object.defineProperty(window, 'location', {
      configurable: true,
      writable: true,
      value: { ...window.location, reload },
    })
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('isChunkLoadError_ChunkFailureMessage_ReturnsTrue', () => {
    expect(isChunkLoadError(new TypeError('Failed to fetch dynamically imported module: http://x/a.js'))).toBe(true)
    expect(isChunkLoadError(new Error('ChunkLoadError: Loading chunk 3 failed'))).toBe(true)
    expect(isChunkLoadError(new Error('Importing a module script failed.'))).toBe(true)
  })

  it('isChunkLoadError_OtherError_ReturnsFalse', () => {
    expect(isChunkLoadError(new Error('Cannot read properties of undefined'))).toBe(false)
    expect(isChunkLoadError(undefined)).toBe(false)
  })

  it('分块加载失败_首次_自动刷新一次并写入标记', () => {
    render(
      <ChunkErrorBoundary>
        <Boom error={new TypeError('Failed to fetch dynamically imported module: http://localhost/assets/x.js')} />
      </ChunkErrorBoundary>,
    )

    expect(reload).toHaveBeenCalledTimes(1)
    expect(window.sessionStorage.getItem(RELOAD_FLAG)).toBe('1')
  })

  it('分块加载失败_已自动刷新过_不再刷新而是展示可读提示与刷新按钮', () => {
    window.sessionStorage.setItem(RELOAD_FLAG, '1')

    render(
      <ChunkErrorBoundary>
        <Boom error={new TypeError('Failed to fetch dynamically imported module: http://localhost/assets/x.js')} />
      </ChunkErrorBoundary>,
    )

    expect(reload).not.toHaveBeenCalled()
    expect(screen.getByText(/页面资源已更新/)).toBeTruthy()
    expect(screen.getByLabelText('chunk-reload')).toBeTruthy()
  })

  it('点击刷新按钮_清除标记并刷新', () => {
    window.sessionStorage.setItem(RELOAD_FLAG, '1')
    render(
      <ChunkErrorBoundary>
        <Boom error={new TypeError('Failed to fetch dynamically imported module: http://localhost/assets/x.js')} />
      </ChunkErrorBoundary>,
    )

    fireEvent.click(screen.getByLabelText('chunk-reload'))

    expect(window.sessionStorage.getItem(RELOAD_FLAG)).toBeNull()
    expect(reload).toHaveBeenCalledTimes(1)
  })

  it('非分块错误_不自动刷新_提示文案区分', () => {
    render(
      <ChunkErrorBoundary>
        <Boom error={new Error('Cannot read properties of undefined')} />
      </ChunkErrorBoundary>,
    )

    expect(reload).not.toHaveBeenCalled()
    expect(screen.getByText(/这个页面加载失败了/)).toBeTruthy()
  })

  it('无错误_原样渲染子节点', () => {
    render(
      <ChunkErrorBoundary>
        <div>正常内容</div>
      </ChunkErrorBoundary>,
    )

    expect(screen.getByText('正常内容')).toBeTruthy()
  })
})
