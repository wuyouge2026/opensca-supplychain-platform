# HTML 报告模板目录

存放 Jinja2 渲染所需的模板文件与本地静态资源。

## 模板文件

| 文件 | 用途 |
| --- | --- |
| `report.html` | 单页供应链安全评估报告（默认模板） |
| `evaluation/index.html` | 评估报告外壳（组合下方分节模板） |
| `evaluation/cover.html` | 封面 |
| `evaluation/nav.html` | 目录导航 |
| `evaluation/dashboard.html` | 总览/评分 |
| `evaluation/risk_list.html` | 风险清单 |
| `evaluation/reachability.html` | 可达性分析 |
| `evaluation/compliance.html` | 等保合规 |
| `evaluation/binary_scan.html` | 二进制扫描 |
| `evaluation/sbom.html` | SBOM 清单 |
| `evaluation/appendix.html` | 附录 |
| `docx/*.docx` | Word 报告模板 |

## 静态资源（随报告交付，完全离线）

渲染时 `HTMLRenderer._copy_assets()` 会把整个 `assets/` 目录复制到报告同级目录，
因此报告只需连同 `assets/` 一起拷贝即可离线打开，**不向任何 CDN 发起请求**（审计 P2-8）。

| 文件 | 说明 |
| --- | --- |
| `assets/echarts.min.js` | ECharts 离线包 |
| `assets/tailwind.min.css` | Tailwind 离线构建产物（只含模板实际使用的类，约 17KB） |
| `assets/style.css` | 历史遗留样式文件，当前模板未引用（保留待确认是否清理） |

## Tailwind 离线重建（模板改动后需执行）

模板不再引用 `cdn.tailwindcss.com`。模板里新增/修改 Tailwind 类后，需重新生成 CSS：

```bash
# 在 opensca/ 目录下执行（content glob 相对 cwd 解析）
docker run --rm -v "$PWD:/work" -w /work public.ecr.aws/docker/library/node:22-alpine \
  npx --yes tailwindcss@3.4.5 \
  -c opensca_scanner/tailwind/tailwind.config.js \
  -i opensca_scanner/tailwind/input.css \
  -o opensca_scanner/opensca_scanner/templates/assets/tailwind.min.css --minify
```

配置与输入文件：`opensca_scanner/tailwind/tailwind.config.js`、`opensca_scanner/tailwind/input.css`。

> 说明：镜像源使用 `public.ecr.aws/docker/library/*`（本环境 Docker Hub 不可达）；
> Tailwind 版本固定为 3.4.5，与离线前 CDN 所用版本一致，避免样式漂移。

## 渲染说明

模板使用 Jinja2 渲染，`autoescape` 显式开启（报告会插入项目名/组件名等外部字符串，
不开启即形成报告的存储型 XSS）。模板内联 `<style>` 保留少量自定义类
（`severity-*`、`priority-*`、`nav-link`、`risk-row` 等），不属于 Tailwind 产物。
