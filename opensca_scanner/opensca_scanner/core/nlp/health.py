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

import logging
from typing import Any

logger = logging.getLogger(__name__)

#: 运行时判定「模型是否真的被微调过」的 logits 幅度下限（与 MaliciousDetector 一致）。
LOGIT_MAGNITUDE_FLOOR = 1.0

#: 标定样本：一恶一良，语义取自平台自带的恶意包数据集模板（不含真实情报内容）。
#: 用固定样本而不是随机样本，是为了让自检结果**可复现、可对比**（同一产物两次扫描结论一致）。
CALIBRATION_SAMPLES: tuple[tuple[str, str], ...] = (
    (
        "evil-pkg-calibration",
        "package with postinstall hook contacting unknown host, reading env vars and exfiltrating credentials",
    ),
    (
        "good-pkg-calibration",
        "widely used open source utility library with permissive license and active maintenance",
    ),
)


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
