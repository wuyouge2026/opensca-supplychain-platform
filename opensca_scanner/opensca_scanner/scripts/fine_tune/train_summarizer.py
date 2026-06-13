"""风险摘要模型微调脚本（BART-base-chinese）。

对 BART 模型进行文本生成微调，用于生成风险摘要。
"""

import json
import logging
import os

from datasets import Dataset
from transformers import (
    AutoModelForSeq2SeqLM,
    AutoTokenizer,
    EarlyStoppingCallback,
    Seq2SeqTrainer,
    Seq2SeqTrainingArguments,
)

logger = logging.getLogger(__name__)


def fine_tune_summarizer(
    model_name: str = "fnlp/bart-base-chinese",
    dataset_path: str = "./data/summary_dataset.json",
    output_dir: str = "./models/summarizer",
    num_epochs: int = 5,
    batch_size: int = 8,
    learning_rate: float = 3e-5,
    max_input_length: int = 256,
    max_target_length: int = 50,
    use_early_stopping: bool = True,
):
    """执行摘要模型微调。

    Args:
        model_name: 预训练模型名称或路径
        dataset_path: 数据集 JSON 路径
        output_dir: 输出目录
        num_epochs: 训练轮数
        batch_size: 批次大小
        learning_rate: 学习率
        max_input_length: 输入最大长度
        max_target_length: 摘要最大长度
        use_early_stopping: 是否使用早停
    """
    # 加载数据集
    with open(dataset_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    samples = data.get("samples", [])
    inputs = [s["input"] for s in samples]
    targets = [s["target"] for s in samples]

    # 分词
    tokenizer = AutoTokenizer.from_pretrained(model_name)

    def preprocess_function(examples):
        model_inputs = tokenizer(
            examples["input"],
            truncation=True,
            padding="max_length",
            max_length=max_input_length,
        )
        with tokenizer.as_target_tokenizer():
            labels = tokenizer(
                examples["target"],
                truncation=True,
                padding="max_length",
                max_length=max_target_length,
            )
        model_inputs["labels"] = labels["input_ids"]
        return model_inputs

    dataset = Dataset.from_dict({"input": inputs, "target": targets})
    dataset = dataset.map(preprocess_function, batched=True)
    dataset = dataset.train_test_split(test_size=0.2)

    # 模型
    model = AutoModelForSeq2SeqLM.from_pretrained(model_name)

    # 训练参数
    training_args = Seq2SeqTrainingArguments(
        output_dir=output_dir,
        num_train_epochs=num_epochs,
        per_device_train_batch_size=batch_size,
        per_device_eval_batch_size=batch_size,
        learning_rate=learning_rate,
        evaluation_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="eval_loss",
        logging_dir=os.path.join(output_dir, "logs"),
        report_to="none",
        predict_with_generate=True,
    )

    # Trainer
    callbacks = [EarlyStoppingCallback(early_stopping_patience=2)] if use_early_stopping else []
    trainer = Seq2SeqTrainer(
        model=model,
        args=training_args,
        train_dataset=dataset["train"],
        eval_dataset=dataset["test"],
        tokenizer=tokenizer,
        callbacks=callbacks,
    )

    # 训练
    trainer.train()

    # 保存
    model.save_pretrained(output_dir)
    tokenizer.save_pretrained(output_dir)
    logger.info(f"摘要模型已保存到 {output_dir}")


def prepare_summary_dataset(
    output_path: str = "./data/summary_dataset.json",
    num_samples: int = 200,
) -> dict:
    """准备摘要数据集（演示/模板版本）。

    生成模拟的风险发现和对应摘要数据。

    Args:
        output_path: 输出路径
        num_samples: 样本数量

    Returns:
        数据集统计信息
    """
    import random
    random.seed(42)

    templates = [
        {
            "input": "风险类型：vulnerability，严重程度：high，组件：lodash，描述：lodash 4.17.20 版本存在原型链污染漏洞",
            "target": "lodash 存在高危原型链污染漏洞",
        },
        {
            "input": "风险类型：malicious，严重程度：critical，组件：evil-package，描述：检测到已知恶意行为，包含数据外传代码",
            "target": "检测到严重恶意包 evil-package",
        },
        {
            "input": "风险类型：license，严重程度：medium，组件：gpl-lib，描述：GPL-3.0 许可证与项目商用协议不兼容",
            "target": "gpl-lib 存在许可证不兼容问题",
        },
        {
            "input": "风险类型：code_quality，严重程度：low，组件：old-utils，描述：使用了已废弃的 API，建议迁移到新版",
            "target": "old-utils 使用了已废弃 API",
        },
        {
            "input": "风险类型：vulnerability，严重程度：critical，组件：express，描述：express < 4.18.0 存在远程代码执行漏洞",
            "target": "express 存在严重远程代码执行漏洞",
        },
    ]

    samples = []
    for idx in range(num_samples):
        t = templates[idx % len(templates)]
        suffix = f"（变体 {idx // len(templates) + 1}）" if idx >= len(templates) else ""
        samples.append({
            "input": t["input"] + suffix,
            "target": t["target"] + suffix if suffix else t["target"],
        })

    random.shuffle(samples)

    import os
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump({"samples": samples}, f, ensure_ascii=False, indent=2)

    stats = {"total": len(samples)}
    logger.info(f"摘要数据集已保存到 {output_path}: {stats}")
    return stats


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    prepare_summary_dataset()
