"""报告渲染器抽象基类。"""

from abc import ABC, abstractmethod

from opensca_scanner.core.models import Report


class ReportRenderer(ABC):
    """报告渲染器抽象基类。

    所有具体渲染器（HTML、JSON 等）应继承此类。
    """

    @abstractmethod
    def render(self, report: Report, output_path: str) -> str:
        """渲染报告到文件。

        Args:
            report: 报告数据模型
            output_path: 输出文件路径

        Returns:
            生成的报告文件路径
        """
        pass
