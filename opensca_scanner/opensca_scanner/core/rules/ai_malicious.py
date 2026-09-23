"""AI 驱动的恶意包检测规则。

基于 NLP 模型对组件进行智能恶意包检测，作为现有恶意包规则的补充。
"""

import logging
import os
from typing import Any

from opensca_scanner.core.models import Component, Finding
from opensca_scanner.core.nlp.detector import MaliciousDetector
from opensca_scanner.core.rules.base import BaseRule

logger = logging.getLogger(__name__)


def _use_onnx_enabled() -> bool:
    """是否启用 ONNX Runtime 推理。

    默认开启：检测器会先看模型目录下是否存在 ``onnx/model.onnx``，不存在则自动回退
    PyTorch，因此默认开启是安全的。若需排查 ONNX / PyTorch 的数值差异，可设
    ``OPENSCA_AI_USE_ONNX=false`` 强制走 PyTorch。
    """
    raw = (os.environ.get("OPENSCA_AI_USE_ONNX") or "true").strip().lower()
    return raw not in {"0", "false", "no", "off"}


class AIMaliciousRule(BaseRule):
    """AI 恶意包检测规则。

    使用 NLP 模型分析组件的名称、描述等信息，
    输出恶意概率，发现异常时生成 Finding。

    优先级设置为 25（介于 MaliciousRule(20) 和 SourceRiskRule(30) 之间）。
    """

    rule_id = "AI_MALICIOUS"
    rule_name = "AI 恶意包检测"
    category = "malicious"
    priority = 25

    def __init__(
        self,
        model_path: str,
        threshold: float = 0.8,
        device: str = "cpu",
    ):
        """初始化 AI 恶意包检测规则。

        Args:
            model_path: NLP 模型路径
            threshold: 判定阈值 (0.0-1.0)
            device: 推理设备
        """
        self._model_path = model_path
        self._threshold = threshold
        self._device = device
        # 是否启用 ONNX 推理（默认开启；无 onnx/model.onnx 时检测器自动回退 PyTorch）
        self._use_onnx = _use_onnx_enabled()
        self._detector: MaliciousDetector | None = None

    @property
    def detector(self) -> MaliciousDetector | None:
        """懒加载检测器。"""
        if self._detector is None:
            try:
                self._detector = MaliciousDetector(
                    model_path=self._model_path,
                    device=self._device,
                    threshold=self._threshold,
                    use_onnx=self._use_onnx,
                )
                if not self._detector.is_model_ready():
                    logger.warning(
                        f"AI 模型路径不存在或模型文件不完整: {self._model_path}"
                    )
                    self._detector = None
            except Exception as e:
                logger.warning(f"AI 模型加载失败: {e}")
                self._detector = None
        return self._detector

    def analyze(
        self, component: Component, context: dict[str, Any]
    ) -> list[Finding]:
        """对组件执行 AI 恶意包检测。

        Args:
            component: 待分析组件
            context: 规则执行上下文

        Returns:
            检测到恶意行为时返回 Finding 列表，否则空列表
        """
        if self.detector is None:
            return []

        # 获取组件描述（从 context 或 raw_metadata 中提取）
        description = component.raw_metadata.get("description", "")
        ecosystem = component.language or ""

        result = self.detector.predict(
            package_name=component.name,
            description=description,
            vendor=component.vendor,
            ecosystem=ecosystem,
        )

        if result.get("error"):
            logger.warning(
                f"AI 检测失败 [{component.name}]: {result['error']}"
            )
            return []

        # 如果模型未 fine-tune（logit 值太小），跳过
        if not result.get("is_fine_tuned", False):
            return []

        if result.get("is_malicious", False):
            malicious_prob = result["malicious_prob"]

            # 根据概率确定严重级别
            if malicious_prob > 0.95:
                severity = "critical"
            elif malicious_prob > 0.9:
                severity = "high"
            else:
                severity = "medium"

            return [
                Finding(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    category=self.category,
                    severity=severity,
                    description=(
                        f"AI 检测到恶意包嫌疑: {component.name} "
                        f"(置信度: {malicious_prob:.1%})"
                    ),
                    recommendation=(
                        f"AI 模型判定此组件为恶意包（置信度 {malicious_prob:.1%}），"
                        "请立即检查并替换。"
                    ),
                    extra_data={
                        # 显式写 source：不写的话结果侧会按 rule_id 前缀兜底成 "ai"（AI_MALICIOUS
                        # 在下划线处被切断），于是引擎面板对不上、结果里多一个叫 ai 的裸块。
                        "source": "ai_malicious",
                        "ai_malicious_prob": malicious_prob,
                        "ai_benign_prob": result["benign_prob"],
                        "model_path": self._model_path,
                    },
                    component_name=component.name,
                    component_version=component.version,
                )
            ]

        return []
