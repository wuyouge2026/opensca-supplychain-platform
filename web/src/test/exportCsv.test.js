import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { escapeCsvCell, exportCsv } from '../utils'

// 导出类按钮（资产 CSV / 风险导出 / 审计日志导出）都走这两个工具函数。
// 关键契约：中文用 BOM 保证 Excel 不乱码；含逗号/引号/换行的单元格必须转义，
// 否则导出的 CSV 列会错位。

describe('CSV 导出工具', () => {
  let captured

  beforeEach(() => {
    captured = null
    // jsdom 没有实现 createObjectURL，这里补上并顺便捕获待下载内容
    URL.createObjectURL = vi.fn((blob) => {
      captured = blob
      return 'blob:mock'
    })
    URL.revokeObjectURL = vi.fn()
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('escapeCsvCell_普通值_原样返回', () => {
    expect(escapeCsvCell('lodash')).toBe('lodash')
    expect(escapeCsvCell(12)).toBe('12')
    expect(escapeCsvCell(null)).toBe('')
  })

  it('escapeCsvCell_含逗号或引号或换行_加引号并双写引号', () => {
    expect(escapeCsvCell('a,b')).toBe('"a,b"')
    expect(escapeCsvCell('a"b')).toBe('"a""b"')
    expect(escapeCsvCell('a\nb')).toBe('"a\nb"')
  })

  it('exportCsv_写出带BOM的UTF8内容并触发下载', async () => {
    exportCsv('x.csv', ['组件', '漏洞数'], [['lodash,带逗号', 3]])

    expect(URL.createObjectURL).toHaveBeenCalledTimes(1)
    // Blob.text() 按规范会吃掉开头 BOM，这里校验原始字节（Excel 靠 BOM 识别 UTF-8 中文）
    const bytes = new Uint8Array(await captured.arrayBuffer())
    expect([bytes[0], bytes[1], bytes[2]]).toEqual([0xEF, 0xBB, 0xBF])
    const text = await captured.text()
    expect(text).toContain('组件,漏洞数')
    expect(text).toContain('"lodash,带逗号",3')
    expect(text).toContain('\r\n')
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:mock')  })
})