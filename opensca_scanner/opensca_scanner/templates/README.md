# HTML 报告模板目录

存放 Jinja2 渲染所需的 HTML 报告模板文件。

## 模板文件

- `base.html` — 基础布局模板（Header/Footer/Nav）
- `cover.html` — 封面页
- `summary.html` — 综合评分页（雷达图 + 评分仪表 + 统计）
- `risk_list.html` — 风险列表页
- `component_detail.html` — 组件详情页
- `license.html` — 许可证页
- `sbom.html` — SBOM 清单页
- `appendix.html` — 附录页

## 静态资源

- `assets/echarts.min.js` — ECharts 离线包
- `assets/style.css` — TailwindCSS 编译产物 + 自定义样式

## 说明

模板使用 Jinja2 语法渲染，配合 TailwindCSS 和 ECharts 实现专业报告样式。
