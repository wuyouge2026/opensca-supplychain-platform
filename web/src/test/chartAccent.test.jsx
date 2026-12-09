import { describe, it, expect, vi, afterEach } from 'vitest'
import { chartAccent } from '../pages/Dashboard'

/**
 * ECharts 主题色取值（canvas 不解析 CSS var）回归锁定。
 * chartAccent 从 body 的 --os-accent 读取计算值，CSS 未注入时回落 #3266e3。
 */
describe('chartAccent', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    document.body.style.removeProperty('--os-accent')
  })

  it('CSS 变量已定义时返回其计算值', () => {
    document.body.style.setProperty('--os-accent', '#81a7ff')
    expect(chartAccent()).toBe('#81a7ff')
  })

  it('CSS 变量缺失时回落 #3266e3', () => {
    document.body.style.removeProperty('--os-accent')
    expect(chartAccent()).toBe('#3266e3')
  })
})