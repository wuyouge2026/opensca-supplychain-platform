"""导出 ONNX 模型加速推理。"""

import logging
import os

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

logger = logging.getLogger(__name__)


def export_to_onnx(model_path: str, output_path: str = None):
    """将 PyTorch 模型导出为 ONNX 格式。

    Args:
        model_path: PyTorch 模型路径
        output_path: ONNX 输出路径（默认 model_path/onnx/model.onnx）
    """
    if output_path is None:
        output_path = os.path.join(model_path, "onnx", "model.onnx")

    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    model = AutoModelForSequenceClassification.from_pretrained(model_path)
    tokenizer = AutoTokenizer.from_pretrained(model_path)

    model.eval()

    # dummy input
    dummy_input = tokenizer(
        "test input", return_tensors="pt", padding=True, truncation=True, max_length=256
    )

    torch.onnx.export(
        model,
        (dummy_input["input_ids"], dummy_input["attention_mask"]),
        output_path,
        input_names=["input_ids", "attention_mask"],
        output_names=["logits"],
        dynamic_axes={
            "input_ids": {0: "batch_size", 1: "seq_len"},
            "attention_mask": {0: "batch_size", 1: "seq_len"},
        },
        opset_version=14,
        # 使用传统（TorchScript）导出器：新版 torch 默认的 dynamo 导出器产出的图
        # 在 onnxruntime 量化（quantize_dynamic）时会报
        # "Inferred shape and existing shape differ in dimension 0: (768) vs (2)"，
        # 且会拆出外置数据文件；传统导出器产出单文件且可正常量化（实测 390MB → 98MB）。
        dynamo=False,
    )

    # 保存 tokenizer 到同目录
    tokenizer.save_pretrained(os.path.dirname(output_path))
    logger.info(f"ONNX 模型已导出到 {output_path}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    export_to_onnx(model_path="./models/fine-tuned")
