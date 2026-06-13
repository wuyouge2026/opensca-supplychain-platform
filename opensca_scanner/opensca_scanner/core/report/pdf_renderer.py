"""PDF 报告渲染器。

使用 Playwright（Python）将 HTML 报告渲染为 PDF 文件。
支持 A4 纸张、背景打印、ECharts 图表等待等特性。
"""

import asyncio
import logging
import os
import tempfile
from pathlib import Path
from typing import Optional

from opensca_scanner.core.models import Report
from opensca_scanner.core.report.html_renderer import HTMLRenderer
from opensca_scanner.core.report.renderer import ReportRenderer

logger = logging.getLogger(__name__)


class PDFRenderer(ReportRenderer):
    """PDF 报告渲染器。

    通过 HTMLRenderer 先生成临时 HTML 文件，再使用 Playwright 将 HTML
    渲染为 PDF。支持等待 ECharts 图表渲染完成后再生成 PDF。

    Attributes:
        html_renderer: HTMLRenderer 实例，用于生成中间 HTML 文件
        template_dir: 模板目录路径
        _available: Playwright 是否可用
    """

    def __init__(
        self,
        html_renderer: HTMLRenderer,
        template_dir: str = "",
    ):
        """初始化 PDF 渲染器。

        Args:
            html_renderer: HTMLRenderer 实例
            template_dir: 模板目录路径（可选，传入后将覆盖 html_renderer 的模板目录）

        Raises:
            ImportError: 如果 Playwright 未安装，在 render() 时抛出
        """
        self.html_renderer = html_renderer
        if template_dir:
            self.html_renderer.template_dir = template_dir
        self._available = True
        self._check_playwright()

    def _check_playwright(self) -> None:
        """检查 Playwright 是否可用。

        尝试导入 playwright.async_api，如果失败则将 _available 设为 False。
        """
        try:
            import playwright.async_api  # noqa: F401
        except ImportError:
            self._available = False
            logger.warning(
                "Playwright 未安装。PDF 导出功能不可用。"
                "安装方法: pip install playwright && python -m playwright install chromium"
            )

    def render(self, report: Report, output_path: str) -> str:
        """渲染报告为 PDF 文件。

        流程：
        1. 使用 HTMLRenderer 生成临时 HTML 文件
        2. 使用 Playwright 打开 HTML 文件并渲染为 PDF
        3. 等待 ECharts 图表渲染完成
        4. 清理临时 HTML 文件

        Args:
            report: 报告数据模型
            output_path: 输出 PDF 文件路径

        Returns:
            生成的 PDF 文件路径

        Raises:
            ImportError: 如果 Playwright 未安装
            RuntimeError: 如果 PDF 生成过程中发生错误
        """
        if not self._available:
            raise ImportError(
                "Playwright is required for PDF export. Install it with: "
                "pip install playwright && python -m playwright install chromium"
            )

        # Step 1: Create temporary HTML file
        temp_html_fd = tempfile.NamedTemporaryFile(
            suffix=".html", delete=False, mode="w", encoding="utf-8"
        )
        temp_html_path = temp_html_fd.name
        temp_html_fd.close()

        try:
            # Step 2: Generate HTML content via HTMLRenderer
            self.html_renderer.render(report, temp_html_path)

            # Step 3: Convert HTML to PDF using Playwright
            pdf_path = self._generate_pdf(temp_html_path, output_path)

            logger.info(f"PDF 报告已生成: {pdf_path}")
            return pdf_path

        except Exception as e:
            logger.error(f"PDF 生成失败: {e}")
            raise RuntimeError(f"PDF 生成失败: {e}") from e

        finally:
            # Step 4: Clean up temporary HTML file
            self._cleanup_temp_file(temp_html_path)

    def _generate_pdf(self, html_path: str, output_path: str) -> str:
        """使用 Playwright 将 HTML 文件转换为 PDF。

        Args:
            html_path: 临时 HTML 文件路径
            output_path: 输出 PDF 文件路径

        Returns:
            生成的 PDF 文件路径
        """
        # 使用 asyncio.run() 包装异步逻辑
        asyncio.run(self._async_generate_pdf(html_path, output_path))
        return output_path

    async def _async_generate_pdf(
        self, html_path: str, output_path: str
    ) -> None:
        """Playwright 异步 PDF 生成逻辑。

        Args:
            html_path: 临时 HTML 文件路径
            output_path: 输出 PDF 文件路径
        """
        # 将文件路径转换为 file:// URL
        html_url = Path(html_path).resolve().as_uri()

        from playwright.async_api import async_playwright

        async with async_playwright() as p:
            browser = await p.chromium.launch()
            context = await browser.new_context(
                viewport={"width": 1280, "height": 1024},
                locale="zh-CN",
            )
            page = await context.new_page()

            try:
                # 导航到 HTML 文件，等待网络空闲（确保 CDN 资源加载完成）
                await page.goto(html_url, wait_until="networkidle", timeout=30000)

                # 等待 ECharts 画布渲染完成
                await self._wait_for_echarts(page)

                # 生成 PDF
                await page.pdf(
                    path=output_path,
                    format="A4",
                    print_background=True,
                    margin={
                        "top": "15mm",
                        "right": "15mm",
                        "bottom": "15mm",
                        "left": "15mm",
                    },
                )

            finally:
                await page.close()
                await context.close()
                await browser.close()

    async def _wait_for_echarts(self, page) -> None:
        """等待 ECharts 图表渲染完成。

        先等待 radarChart 的 canvas 元素出现，再等待额外时间
        确保 ECharts 动画完成。

        Args:
            page: Playwright Page 对象
        """
        try:
            # 等待 radarChart 对应的 canvas 元素出现在 DOM 中
            await page.wait_for_selector(
                "#radarChart canvas", timeout=10000
            )
            # 额外等待以确保 ECharts 动画完成
            await page.wait_for_timeout(1000)
            logger.debug("ECharts 图表渲染完成")
        except Exception as e:
            logger.warning(f"等待 ECharts 渲染超时: {e}")

    def _cleanup_temp_file(self, file_path: str) -> None:
        """清理临时文件。

        Args:
            file_path: 要删除的文件路径
        """
        try:
            if os.path.exists(file_path):
                os.unlink(file_path)
                logger.debug(f"临时文件已清理: {file_path}")
        except OSError as e:
            logger.warning(f"清理临时文件失败: {file_path} - {e}")
