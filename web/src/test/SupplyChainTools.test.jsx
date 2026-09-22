import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import SupplyChainTools from '../pages/SupplyChainTools'
import { CAPABILITY_TOOLS } from '../constants/toolCapabilities'

/**
 * 平台能力总览页（5 张卡 + 闭环流程图）。
 *
 * 单工具正文已并入 /tools/<key>（见 ToolDetail.test.jsx），本页只做总览，
 * 所以这里守的是"5 张卡都在"与"不再残留单工具聚焦模式"。
 */
describe('供应链安全能力总览', () => {
  it('渲染 5 张能力卡与闭环流程', () => {
    render(<MemoryRouter><SupplyChainTools /></MemoryRouter>)
    expect(screen.getByText('供应链安全工具链')).toBeTruthy()
    CAPABILITY_TOOLS.forEach((tool) => {
      expect(screen.getByText(tool.name)).toBeTruthy()
    })
    expect(screen.getByText('供应链安全闭环')).toBeTruthy()
    // 单工具聚焦已迁到统一工具页，本页不该再有"返回工具总览"
    expect(screen.queryByText('返回工具总览')).toBeNull()
  })
})
