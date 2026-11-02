"""综合报告口径包：合并"技术检测 × 检测表评估"的呈现层合成。

职责边界（CON-1，见 plan.md）：
- 只做呈现层合成（综合判定、交叉印证、上下文组装）；
- 不重算技术评分（``core/scoring``）与检测表口径（``core/checklist``），只消费其结构化输出；
- Java / 前端不接触本包逻辑，渲染口径唯一实现在扫描服务侧。
"""

from .policy import CompositeVerdict, composite_verdict, load_policy
from .renderer import CompositeDocxRenderer, default_manifest_path, default_template_path

__all__ = [
    "CompositeVerdict",
    "composite_verdict",
    "load_policy",
    "CompositeDocxRenderer",
    "default_template_path",
    "default_manifest_path",
]
