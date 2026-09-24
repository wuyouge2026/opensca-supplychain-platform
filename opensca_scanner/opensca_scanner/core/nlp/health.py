"""AI 检测器的可用性自检。

为什么需要它：AI 恶意包检测在三种完全不同的情况下都会「一个都不报」——
① 根本没启用（规则未注册）；② 依赖/模型缺失，每次推理抛异常被吞掉；
③ 模型在但**没有判别力**（未微调、或用错产物，logits 幅度小于阈值）。
这三种在界面上长得一模一样（都是「0 条」），用户无法区分「没查」与「没问题」，
也无法据此采取行动。这里把「能不能用」探明，并连证据（探针数值）一起上报。

判定口径与运行时保护保持一致：运行时用 logits 幅度 > 1.0 判断模型是否真的被微调过
（见 ``MaliciousDetector``），自检也用同一条线——**但两者目的不同**：运行时是拒绝拿
无意义的输出去报漏洞；自检是把这个事实**说出来**，而不是静默地什么都不报。
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

#: 运行时判定「模型是否真的被微调过」的 logits 幅度下限（与 MaliciousDetector 一致）。
LOGIT_MAGNITUDE_FLOOR = 1.0

#: 标定样本：一恶一良，取自**真实世界**（不是数据集模板）。
#: 为什么必须是真实世界的样子：推理时模型看到的是「包名 + 注册表描述」，恶意包往往已被下架
#: （描述为空），正常包则是自己真实的注册表描述。拿模板味的标定样本去探，会把一个在真实分布上
#: 工作正常的模型误判成「无判别力」——探针口径必须与推理输入同分布。
#: 用固定样本而不是随机样本，是为了让自检结果**可复现、可对比**（同一产物两次扫描结论一致）。
CALIBRATION_SAMPLES: tuple[tuple[str, str], ...] = (
    # 真实恶意包（已从注册表下架 ⇒ 无描述，正是代表性的形态）
    ("crossenv", ""),
    # 真实正常包（用其真实注册表描述）
    ("lodash", "A modern JavaScript utility library delivering modularity, performance & extras."),
)


def training_data_of(model_path: str) -> dict[str, Any]:
    """读取产物旁的 meta.json，说明模型是**用什么数据**训的与适用边界。

    为什么要带上它：用模板合成数据训出来的模型（名字形如 evil-pkg-1 + 固定描述）在留出集上
    能拿满分，但对真实恶意包几乎没有泛化能力——不把前提说清楚，界面上的「已启用」会被读成
    「有真实检出能力」。取不到 meta（例如用户直接挂了个模型目录）就如实说 unknown，不猜。

    Returns:
        ``{kind, dataset_id, metrics, limitations, note}``
    """
    info: dict[str, Any] = {"kind": "unknown", "note": "未找到产物元数据（meta.json），训练数据来源未知"}
    if not model_path:
        return info
    meta_path = Path(model_path) / "meta.json"
    if not meta_path.is_file():
        return info
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except Exception as exc:
        info["note"] = f"产物元数据不可读：{exc}"
        return info

    kind = str(meta.get("dataset_kind") or "").strip() or "unknown"
    info.update({
        "kind": kind,
        "dataset_id": meta.get("dataset_id"),
        "metrics": meta.get("metrics") or {},
        "limitations": meta.get("limitations") or "",
    })
    if kind == "synthetic":
        info["note"] = (
            "该模型用**合成模板样本**训练（名字形如 evil-pkg-N + 固定描述），只能识别已收录的模板模式，"
            "不代表对真实恶意包的检出能力；上生产前必须用真实情报/真实正常包重训。"
        )
    elif kind == "real":
        info["note"] = "该模型使用真实标注数据训练；指标以 meta.metrics 为准（仍建议关注数据时效与分布漂移）"
    else:
        info["note"] = "训练数据来源未标注（旧产物或无 meta）：无法判断其对真实数据的适用性，请人工确认"
    return info


def probe_detector(detector: Any) -> dict[str, Any]:
    """用标定样本探一次检测器，返回可上报的结论（含证据）。

    Args:
        detector: ``MaliciousDetector`` 实例（或其兼容替身）

    Returns:
        ``{
            available: bool,          # 能否用于判定（依赖齐备且模型有判别力）
            reason: str | None,       # 不可用时的可读原因（可直接展示给用户）
            malicious_prob / benign_prob: float,
            logit_magnitude: float,
            separated: bool,          # 恶意样本概率是否高于良性样本（诊断用，不作门禁）
            error: str | None,
        }``
    """
    results: list[dict[str, Any]] = []
    for name, description in CALIBRATION_SAMPLES:
        try:
            results.append(detector.predict(name, description, "", ""))
        except Exception as exc:  # 检测器已把异常转成 error 字段，这里是兜底
            logger.warning("AI 自检探针失败: %s", exc)
            results.append({"error": str(exc)})

    errors = [str(item.get("error")) for item in results if item.get("error")]
    if errors:
        return {
            "available": False,
            "reason": f"推理不可用：{errors[0]}",
            "malicious_prob": 0.0,
            "benign_prob": 0.0,
            "logit_magnitude": 0.0,
            "separated": False,
            "error": errors[0],
        }

    evil, good = results[0], results[1]
    genuine = bool(evil.get("is_fine_tuned")) and bool(good.get("is_fine_tuned"))
    magnitude = max(float(evil.get("logit_magnitude", 0.0)), float(good.get("logit_magnitude", 0.0)))
    if not genuine:
        return {
            "available": False,
            "reason": (
                f"模型无判别力：标定探针 logits 幅度 {magnitude:.2f} < {LOGIT_MAGNITUDE_FLOOR:.1f}，"
                "疑似未微调或产物无效——该模型不会对任何组件报恶意"
            ),
            "malicious_prob": float(evil.get("malicious_prob", 0.0)),
            "benign_prob": float(good.get("malicious_prob", 0.0)),
            "logit_magnitude": magnitude,
            "separated": False,
            "error": None,
        }

    return {
        "available": True,
        "reason": None,
        "malicious_prob": float(evil.get("malicious_prob", 0.0)),
        "benign_prob": float(good.get("malicious_prob", 0.0)),
        "logit_magnitude": magnitude,
        "separated": float(evil.get("malicious_prob", 0.0)) > float(good.get("malicious_prob", 0.0)),
        "error": None,
    }
