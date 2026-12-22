"""NLP 恶意包检测器。

基于 transformers 的序列分类模型，判断组件是否为恶意包。
默认使用 chinese-roberta-wwm-ext 作为 backbone。
支持 PyTorch 和 ONNX Runtime 两种推理引擎。
"""

import logging
import os
from typing import Any

import numpy as np

logger = logging.getLogger(__name__)


def _load_transformers() -> tuple[Any, Any]:
    """延迟导入 transformers 的分类模型与分词器类。

    顶层导入会让本模块在未安装 transformers/torch 时直接 ImportError；
    延迟导入后，仅启用 AI 能力的环境需要安装这些重型依赖。

    Returns:
        (AutoModelForSequenceClassification, AutoTokenizer)。

    Raises:
        RuntimeError: transformers 未安装。
    """
    try:
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
    except ImportError as exc:
        raise RuntimeError(
            "AI 恶意包检测需要 transformers：pip install 'opensca-scanner[ai]'"
        ) from exc
    return AutoModelForSequenceClassification, AutoTokenizer


class MaliciousDetector:
    """恶意包 NLP 检测器。

    加载预训练模型（支持 fine-tuned checkpoint 或 base model），
    对组件名称和描述进行推理，返回恶意概率。

    Attributes:
        model_path: 模型路径（含 fine-tuned 权重或 base model）
        device: 推理设备（cpu / cuda）
        threshold: 判定为恶意的概率阈值
        use_onnx: 是否使用 ONNX Runtime 加速推理
    """

    def __init__(
        self,
        model_path: str,
        device: str = "cpu",
        threshold: float = 0.8,
        use_onnx: bool = False,
    ):
        """初始化检测器。

        Args:
            model_path: 模型路径（可同时包含 tokenizer 和 model weights）
            device: 推理设备
            threshold: 判定为恶意的概率阈值
            use_onnx: 是否使用 ONNX Runtime 加速推理（自动检测 ONNX 文件）
        """
        self.model_path = model_path
        self.device = device
        self.threshold = threshold
        self.use_onnx = use_onnx and self._onnx_available()
        self._tokenizer = None
        self._model = None
        self._onnx_session = None

    def _onnx_available(self) -> bool:
        """检查 ONNX 模型文件是否存在。"""
        onnx_path = os.path.join(self.model_path, "onnx", "model.onnx")
        return os.path.isfile(onnx_path)

    @property
    def tokenizer(self):
        """懒加载 tokenizer。

        如果使用 ONNX，优先从 onnx 子目录加载 tokenizer。
        """
        if self._tokenizer is None:
            _, auto_tokenizer = _load_transformers()
            if self.use_onnx:
                onnx_dir = os.path.join(self.model_path, "onnx")
                self._tokenizer = auto_tokenizer.from_pretrained(onnx_dir)
            else:
                self._tokenizer = auto_tokenizer.from_pretrained(self.model_path)
        return self._tokenizer

    @property
    def model(self):
        """懒加载 model（仅 PyTorch 模式）。"""
        if self._model is None:
            auto_model, _ = _load_transformers()
            logger.info(f"正在加载 AI 模型: {self.model_path}")
            try:
                model = auto_model.from_pretrained(self.model_path, num_labels=2)
            except Exception as exc:
                model = self._load_legacy_pytorch_model(auto_model, exc)
            model.eval()
            model.to(self.device)
            self._model = model
            logger.info("AI 模型加载完成")
        return self._model

    def _load_legacy_pytorch_model(self, auto_model, original_error: Exception):
        """兼容旧非 zip 格式 pytorch_model.bin。

        torch>=2.6 默认 weights_only=True，transformers 5.x 直接加载旧权重会抛
        UnpicklingError；部分开源中文模型（如 chinese-roberta-wwm-ext）的权重就是
        旧序列化格式。仅在模型目录为运维显式配置的可信本地目录时回退
        weights_only=False，并忽略 base 模型缺失的随机分类头（strict=False）。
        """
        msg = str(original_error)
        if "weights_only" not in msg:
            raise original_error
        bin_path = os.path.join(self.model_path, "pytorch_model.bin")
        if not os.path.isfile(bin_path):
            raise original_error
        import torch
        from transformers import AutoConfig

        config = AutoConfig.from_pretrained(self.model_path, num_labels=2)
        model = auto_model.from_config(config)
        state = torch.load(bin_path, map_location="cpu", weights_only=False)
        if isinstance(state, dict) and "state_dict" in state and isinstance(state["state_dict"], dict):
            state = state["state_dict"]
        missing, unexpected = model.load_state_dict(state, strict=False)
        logger.warning(
            "旧格式 PyTorch 权重已按 weights_only=False 加载: path=%s missing=%d unexpected=%d",
            bin_path,
            len(missing),
            len(unexpected),
        )
        return model

    @property
    def onnx_session(self):
        """懒加载 ONNX Runtime 会话。"""
        if self._onnx_session is None and self.use_onnx:
            import onnxruntime as ort
            onnx_path = os.path.join(self.model_path, "onnx", "model.onnx")
            logger.info(f"正在加载 ONNX 模型: {onnx_path}")
            self._onnx_session = ort.InferenceSession(onnx_path)
            logger.info("ONNX 模型加载完成")
        return self._onnx_session

    def predict(
        self,
        package_name: str,
        description: str = "",
        vendor: str = "",
        ecosystem: str = "",
    ) -> dict[str, Any]:
        """对单个组件进行恶意包检测。

        Args:
            package_name: 组件名
            description: 组件描述（如有）
            vendor: 厂商名（如有）
            ecosystem: 生态（npm, pypi, maven 等）

        Returns:
            {
                "malicious_prob": float,   # 恶意概率 0.0-1.0
                "benign_prob": float,      # 正常概率
                "is_malicious": bool,      # prob > threshold
                "error": str | None        # 推理出错时的错误信息
            }

        注意：如果模型未经过 fine-tune（随机初始化分类头），
        malicious_prob 将接近 0.5（无意义），is_malicious 应为 False。
        检测器会通过 logits 的绝对值判断模型是否已被 fine-tune。
        """
        if self.use_onnx:
            return self._predict_onnx(package_name, description, vendor, ecosystem)
        return self._predict_pytorch(package_name, description, vendor, ecosystem)

    def _build_input_text(self, package_name: str, description: str, vendor: str, ecosystem: str) -> str:
        """构建统一的模型输入文本。"""
        text_parts = [f"Package: {package_name}"]
        if description:
            text_parts.append(f"Description: {description[:512]}")
        if vendor:
            text_parts.append(f"Vendor: {vendor}")
        if ecosystem:
            text_parts.append(f"Ecosystem: {ecosystem}")
        return "\n".join(text_parts)

    def _predict_pytorch(
        self,
        package_name: str,
        description: str = "",
        vendor: str = "",
        ecosystem: str = "",
    ) -> dict[str, Any]:
        """使用 PyTorch 引擎推理。"""
        try:
            import torch  # 延迟导入：仅 PyTorch 推理路径需要

            text = self._build_input_text(package_name, description, vendor, ecosystem)

            inputs = self.tokenizer(
                text,
                return_tensors="pt",
                truncation=True,
                max_length=256,
                padding="max_length",
            )
            inputs = {k: v.to(self.device) for k, v in inputs.items()}

            with torch.no_grad():
                outputs = self.model(**inputs)
                logits = outputs.logits

            probs = torch.softmax(logits, dim=-1)
            malicious_prob = float(probs[0, 1].cpu().numpy())
            benign_prob = float(probs[0, 0].cpu().numpy())

            # logit 幅度仅作遥测（模型级属性在健康探针中校验一次，见 health.probe_detector）。
            # 实测缺陷（R-14 AI 命中验证抓到）：按单次输入判 is_fine_tuned 会因「无描述 →
            # logits 小」把大多数真实组件静默跳过（hits=0 的根因）——
            # 同一模型对不同输入的 logit 幅度天然波动，不构成「未微调」的证据。
            logit_magnitude = float(torch.abs(logits).max().cpu().numpy())

            is_malicious = malicious_prob > self.threshold

            return {
                "malicious_prob": malicious_prob,
                "benign_prob": benign_prob,
                "is_malicious": is_malicious,
                # 遥测字段（>1.0 表示该输入的 logits 有明显分类偏置）：
                # 健康探针用它做【模型级】就绪校验（标定样本双探针），
                # 业务规则不得再按单输入门控（R-14 实测缺陷）。
                "is_fine_tuned": logit_magnitude > 1.0,
                "logit_magnitude": logit_magnitude,
                "error": None,
            }
        except Exception as e:
            logger.error(f"PyTorch 模型推理失败: {e}", exc_info=True)
            return {
                "malicious_prob": 0.0,
                "benign_prob": 1.0,
                "is_malicious": False,
                "is_fine_tuned": False,
                "error": str(e),
            }

    def _predict_onnx(
        self,
        package_name: str,
        description: str = "",
        vendor: str = "",
        ecosystem: str = "",
    ) -> dict[str, Any]:
        """使用 ONNX Runtime 引擎推理。"""
        try:
            text = self._build_input_text(package_name, description, vendor, ecosystem)

            inputs = self.tokenizer(
                text,
                return_tensors="np",
                truncation=True,
                max_length=256,
                padding="max_length",
            )

            outputs = self.onnx_session.run(
                ["logits"],
                {
                    "input_ids": inputs["input_ids"],
                    "attention_mask": inputs["attention_mask"],
                },
            )
            logits = np.asarray(outputs[0])
            # 用 numpy 实现 softmax，避免 ONNX 推理路径反向依赖 torch
            shifted = logits - logits.max(axis=-1, keepdims=True)
            exp = np.exp(shifted)
            probs = exp / exp.sum(axis=-1, keepdims=True)
            malicious_prob = float(probs[0, 1])
            benign_prob = float(probs[0, 0])

            # 同 PyTorch 路径：logit 幅度仅遥测，不按单输入门控（R-14 实测缺陷）
            logit_magnitude = float(abs(logits).max())

            is_malicious = malicious_prob > self.threshold

            return {
                "malicious_prob": malicious_prob,
                "benign_prob": benign_prob,
                "is_malicious": is_malicious,
                # 遥测字段（同 PyTorch 路径口径）：探针做模型级校验用
                "is_fine_tuned": logit_magnitude > 1.0,
                "logit_magnitude": logit_magnitude,
                "error": None,
            }
        except Exception as e:
            logger.error(f"ONNX 模型推理失败: {e}", exc_info=True)
            return {
                "malicious_prob": 0.0,
                "benign_prob": 1.0,
                "is_malicious": False,
                "is_fine_tuned": False,
                "error": str(e),
            }

    def predict_batch(
        self,
        items: list[dict[str, str]],
        batch_size: int = 16,
    ) -> list[dict[str, Any]]:
        """批量检测多个组件（性能优化）。

        Args:
            items: [{"package_name": "...", "description": "...", ...}, ...]
            batch_size: 每批大小

        Returns:
            每个组件的检测结果列表
        """
        results = []
        # TODO: 后续可重构为真正的 GPU 批量推理，使用 tokenizer(padding=True, return_tensors="pt")
        # 一次性编码全部文本并通过 model(**inputs) 批量前向传播
        for i in range(0, len(items), batch_size):
            batch = items[i : i + batch_size]
            for item in batch:
                result = self.predict(
                    package_name=item.get("package_name", ""),
                    description=item.get("description", ""),
                    vendor=item.get("vendor", ""),
                    ecosystem=item.get("ecosystem", ""),
                )
                results.append(result)
        return results

    def is_model_ready(self) -> bool:
        """检查模型是否可用（文件是否存在）。"""
        config_path = os.path.join(self.model_path, "config.json")
        if not os.path.isfile(config_path):
            return False
        # 支持 pytorch_model.bin 和 model.safetensors 两种格式
        bin_path = os.path.join(self.model_path, "pytorch_model.bin")
        safetensors_path = os.path.join(self.model_path, "model.safetensors")
        return os.path.isfile(bin_path) or os.path.isfile(safetensors_path)
