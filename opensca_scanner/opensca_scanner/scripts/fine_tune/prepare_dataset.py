"""恶意包检测数据集准备脚本。

从公开来源构建恶意包+正常包数据集。
当前为演示/模板版本，实际使用时需替换为真实数据源。
"""
import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def prepare_malicious_dataset(
    output_path: str = "./data/malicious_dataset.json",
    malicious_samples: int = 500,
    benign_samples: int = 500,
) -> dict[str, Any]:
    """准备恶意包检测数据集（演示/模板版本）。

    实际使用时需替换为真实数据源：
    - 恶意包：PyPI 已删除包、npm 恶意包列表、OSV 数据库
    - 正常包：PyPI/npm Top 1000 包

    Args:
        output_path: 输出 JSON 路径
        malicious_samples: 恶意包样本数
        benign_samples: 正常包样本数

    Returns:
        数据集统计信息
    """
    samples = []

    # 模拟恶意包（格式示例）
    k_mal = [
        {"name": "url-parse-lib", "description": "npm package for url parsing", "ecosystem": "npm", "label": 1},
        {"name": "python3-requests", "description": "http library", "ecosystem": "pypi", "label": 1},
        {"name": "ssl-checker-plus", "description": "ssl certificate verification tool", "ecosystem": "npm", "label": 1},
        {"name": "py-crypto-utils", "description": "cryptographic utility functions", "ecosystem": "pypi", "label": 1},
    ]
    # 注意：实际的恶意包名称不能透露 — 这里仅做格式示例

    # 正常包
    k_ben = [
        {"name": "lodash", "description": "JavaScript utility library", "ecosystem": "npm", "label": 0},
        {"name": "requests", "description": "HTTP library for Python", "ecosystem": "pypi", "label": 0},
        {"name": "express", "description": "web framework for Node.js", "ecosystem": "npm", "label": 0},
        {"name": "flask", "description": "micro web framework for Python", "ecosystem": "pypi", "label": 0},
    ]

    # 扩展样本到目标数量（复制+添加噪声）
    import random
    random.seed(42)

    def _augment(base_samples: list[dict], target: int, label: int) -> list[dict]:
        """通过添加后缀/变体扩展样本。"""
        result = []
        idx = 0
        suffixes = ["-v2", "-beta", "-next", "-alt", "-fork", "-plus", "-core", "-lite", "-full", "-extra"]
        while len(result) < target:
            base = base_samples[idx % len(base_samples)]
            suffix = suffixes[(idx // len(base_samples)) % len(suffixes)]
            result.append({
                "name": f"{base['name']}{suffix}",
                "description": f"{base['description']} ({suffix.strip('-')} variant)",
                "ecosystem": base["ecosystem"],
                "label": label,
            })
            idx += 1
        return result[:target]

    samples.extend(_augment(k_mal, malicious_samples, 1))
    samples.extend(_augment(k_ben, benign_samples, 0))

    # 打乱
    random.shuffle(samples)

    # 保存
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", encoding="utf-8") as f:
        json.dump({
            "samples": samples,
            "stats": {
                "malicious": malicious_samples,
                "benign": benign_samples,
                "total": len(samples),
            },
        }, f, ensure_ascii=False, indent=2)

    stats = {"total": len(samples), "malicious": malicious_samples, "benign": benign_samples}
    logger.info(f"数据集已保存到 {output_path}: {stats}")
    return stats


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    prepare_malicious_dataset()
