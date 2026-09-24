import React from 'react'
import ReactEChartsCore from 'echarts-for-react/lib/core'
import { QAXD_THEME_NAME, registerQaxdTheme } from './qaxd'

/**
 * 统一图表外壳：注册并固定使用 QAXD 主题。
 *
 * 为什么要包一层而不是各页面自己写 theme：改造前 16 个图表里只有少数显式配色、其余吃 ECharts
 * 默认色，同一产品出现多套配色与图例/提示框样式。收敛到这一个组件后，新增图表默认就是 QAXD。
 *
 * 用法与 ReactEChartsCore 完全一致（echarts、option、style、...）。
 */
export default function QaxdChart({ echarts, style, notMerge = true, ...rest }) {
  const theme = registerQaxdTheme(echarts)
  return (
    <ReactEChartsCore
      echarts={echarts}
      theme={theme === QAXD_THEME_NAME ? QAXD_THEME_NAME : undefined}
      notMerge={notMerge}
      style={style}
      {...rest}
    />
  )
}
