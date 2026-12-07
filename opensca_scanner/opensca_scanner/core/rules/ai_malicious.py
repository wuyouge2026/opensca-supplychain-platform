"""AI 驱动的恶意包检测规则。

基于 NLP 模型对组件进行智能恶意包检测，作为现有恶意包规则的补充。
"""

import logging
import os
from typing import Any

from opensca_scanner.core.models import Component, Finding
from opensca_scanner.core.nlp.detector import MaliciousDetector
from opensca_scanner.core.nlp.health import probe_detector, training_data_of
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
        # 加载失败原因：写入扫描结果供用户看到「为什么没查」（否则只剩一个 0 条）
        self._load_error: str | None = None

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
                    self._load_error = f"模型目录缺失或不完整: {self._model_path}"
                    self._detector = None
            except Exception as e:
                logger.warning(f"AI 模型加载失败: {e}")
                self._load_error = f"模型加载失败: {e}"
                self._detector = None
        return self._detector

    def status(self) -> dict[str, Any]:
        """本检测器的启用/可用状态（**不依赖是否被调用过**）。

        为什么要它：mock 模式（容器内未配 opensca-cli）下，组件是扫描后由 findings 反推的，
        pipeline 阶段一个组件都没有——规则一次都不会被调用；若状态只在 analyze 里写，
        这类扫描的「检测器状态」就是空的，用户又回到「分不清没查与没问题」。
        调用方只在上下文里取不到状态时才用它（此时本就零命中，hits=0 是正确的）。
        """
        return self._status_entry({})

    def _status_entry(self, context: dict[str, Any]) -> dict[str, Any]:
        """把本检测器的启用/可用状态与证据写进扫描上下文（每轮扫描只探一次）。

        为什么必须上报：AI 检测在「未启用 / 依赖缺失 / 模型无判别力」三种情况下都是
        “一个都不报”，界面上长得一模一样。把状态与探针数值一起交出去，用户才能区分
        「没查」与「没问题」，并知道下一步该做什么。
        """
        store = context.setdefault("detector_status", {})
        entry = store.get(self.rule_id)
        if entry is not None:
            return entry

        entry: dict[str, Any] = {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "kind": "ai",
            "model": self._model_path,
            "threshold": self._threshold,
            "state": "unavailable",
            "reason": None,
            "hits": 0,
            "samples": [],
        }
        if self.detector is None:
            entry["reason"] = self._load_error or "AI 模型不可用（未配置或加载失败）"
        else:
            probe = probe_detector(self.detector)
            entry["probe"] = probe
            if probe.get("available"):
                entry["state"] = "ready"
            else:
                entry["reason"] = probe.get("reason")
        # 训练数据来源与适用边界：合成模板训出来的模型不应被当成“有真实检出能力”
        entry["training_data"] = training_data_of(self._model_path)
        store[self.rule_id] = entry
        return entry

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
        status = self._status_entry(context)
        if self.detector is None:
            return []

        # 获取组件描述（从 context 或 raw_metadata 中提取）
        description = component.raw_metadata.get("description", "")
        ecosystem = component.language or ""
        # R-21 实测根因：trivy 把 language 标为 "library"/"application"（非生态名），
        # "Ecosystem: library" 超出模型训练分布（npm/pypi/maven）→ 判定失真。
        # 生态为泛化值时从 purl 推导真实生态（pkg:pypi/x@v → pypi）。
        if ecosystem in ("", "library", "application") and component.purl.startswith("pkg:"):
            ecosystem = (component.purl.split(":", 2)[-1].split("/", 1)[0] or "").lower()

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

        # R-14 实测：is_fine_tuned 的按输入门控已移除（同一模型对不同输入的 logit 幅度
        # 天然波动，会把无描述的真实组件静默跳过，hits=0 的根因）。模型级就绪由
        # 健康探针（probe_detector）校验，这里只看阈值判定。
        if result.get("is_malicious", False):
            malicious_prob = result["malicious_prob"]
            # 命中计数随状态一起上报：“已启用且命中 N 条”与“已启用但零命中”不是一回事
            status["hits"] = int(status.get("hits", 0)) + 1
            samples = status.setdefault("samples", [])
            if len(samples) < 5:
                samples.append({
                    "name": component.name,
                    "version": component.version or "",
                    "probability": round(float(malicious_prob), 4),
                })

            # 严重度按置信度分档（R-14：阈值 0.5 是评估推荐值，不能靠提阈值消噪，
            # 但"过线即 medium"会让 0.52 的擦边线索与 0.89 的高度可疑在界面上等价，
            # 用户无法据此排优先级。分档只改呈现，不改检出，也不丢命中）。
            if malicious_prob > 0.95:
                severity = "critical"
                guidance = "高度确信为恶意包，请立即隔离并替换该组件。"
            elif malicious_prob > 0.9:
                severity = "high"
                guidance = "很可能是恶意包，请立即核查来源并准备替换。"
            elif malicious_prob >= 0.75:
                severity = "medium"
                guidance = "疑似恶意包，建议核对发布者与安装脚本后再决定处置。"
            else:
                # 0.5(阈值)~0.75：模型只给出"略高于随机"的信号，属辅助线索。
                # 任务 90 的 tr46/is-url/idb-keyval 都落在这一段。
                severity = "low"
                guidance = "低置信度线索，建议人工复核（核对官方源与完整性哈希），不应直接据此阻断。"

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
                        f"AI 模型判定此组件为恶意包嫌疑（置信度 {malicious_prob:.1%}）。"
                        f"{guidance}"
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
