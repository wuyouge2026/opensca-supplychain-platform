/** 报告模板的 Tailwind 离线构建配置。
 *
 *  为什么需要它：报告（HTML 报告 + 评估报告）原先通过 CDN 加载 Tailwind，
 *  内网/隔离环境打开报告会阻塞渲染并外联 cdn.tailwindcss.com（既不可用也暴露
 *  “报告何时被谁打开”）。改为构建期生成一份只含实际使用类的 CSS，
 *  与 ECharts 一样放进 templates/assets/ 随报告交付。
 *
 *  构建（在 opensca/ 目录下执行，content 的 glob 相对 cwd 解析）：
 *    npx --yes tailwindcss@3.4.5 \
 *      -c opensca_scanner/tailwind/tailwind.config.js \
 *      -i opensca_scanner/tailwind/input.css \
 *      -o opensca_scanner/opensca_scanner/templates/assets/tailwind.min.css --minify
 */
module.exports = {
  content: [
    "./opensca_scanner/opensca_scanner/templates/report.html",
    "./opensca_scanner/opensca_scanner/templates/evaluation/**/*.html",
  ],
  theme: {
    extend: {},
  },
  plugins: [],
};
