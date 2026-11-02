"""客户整体报告口径包（客户维度重构 P2）。

职责边界（CON-1）：呈现层合成——技术口径经 ``composite.technical_summary``（core/scoring），
管理评估口径经 ``core/checklist.scoring``，客户综合判定复用 ``composite.policy``（取严）。
"""

from .context import build_customer_context
from .renderer import CustomerReportDocxRenderer, default_manifest_path, default_template_path

__all__ = [
    "build_customer_context",
    "CustomerReportDocxRenderer",
    "default_template_path",
    "default_manifest_path",
]
