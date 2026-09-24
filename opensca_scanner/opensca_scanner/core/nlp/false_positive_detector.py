"""AI 误报识别与降噪模块。

基于规则启发式 + 轻量 ML 模型（LogisticRegression），自动评估风险发现是否为误报。

使用方式:
    detector = FalsePositiveDetector()
    suggestion = detector.predict(finding)        # 单条预测
    suggestions = detector.predict_batch(findings) # 批量预测
"""

import hashlib
import logging
import re
from pathlib import Path
from typing import Any

import numpy as np

from opensca_scanner.core.models import Finding

try:
    import numpy as np
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline

    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

logger = logging.getLogger(__name__)


def _digest_path(model_path: Path) -> Path:
    """返回模型文件对应的 SHA-256 校验文件路径。"""
    return model_path.with_suffix(model_path.suffix + ".sha256")


def _sha256_file(path: Path) -> str:
    """计算文件 SHA-256（用于反序列化前的完整性校验）。"""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

# ─────────────────────────────────────────────
# 误报启发式规则
# ─────────────────────────────────────────────

# 关键词模式 → 加分（越像误报加分越高）
FALSE_POSITIVE_KEYWORDS = [
    # 测试/示例代码
    (r"\btest\b", 0.3),
    (r"\bexample\b", 0.25),
    (r"\bdemo\b", 0.25),
    (r"\bsample\b", 0.2),
    (r"\btodo\b", 0.15),
    # 开发依赖
    (r"\bdev[-_]?tool", 0.2),
    (r"\bbuild[-_]?tool", 0.15),
    (r"\bmock\b", 0.2),
    (r"\bstub\b", 0.15),
    # 自动生成
    (r"\bgenerated\b", 0.2),
    (r"\bauto[-_]?generated\b", 0.25),
    (r"\bprototype\b", 0.15),
    # 文档/配置类
    (r"\.md$", 0.15),
    (r"\.yaml$", 0.1),
    (r"\.json$", 0.05),
    # 低严重性暗示
    (r"\binformational\b", 0.3),
    (r"\bcosmetic\b", 0.25),
    (r"\bminor\b", 0.15),
    # 误报/假阳性关键词
    (r"\bfalse positive\b", 0.4),
    (r"\bnot exploitable\b", 0.35),
]

TRUE_POSITIVE_KEYWORDS = [
    (r"\bcritical\b", 0.25),
    (r"\brce\b", 0.3),
    (r"\bremote code\b", 0.3),
    (r"\barbitrary code\b", 0.3),
    (r"\bbuffer overflow\b", 0.25),
    (r"\bsql injection\b", 0.3),
    (r"\bauthentication bypass\b", 0.25),
    (r"\bprivilege escalation\b", 0.25),
    (r"\bdenial of service\b", 0.15),
    (r"\bCVSS[- ]?[89]\.", 0.3),
    (r"\bCVSS[- ]?10\b", 0.35),
    (r"\bCVE-\d{4}-\d{4,}\b", 0.2),
]

# 已知的误报率较高的引擎/规则
HIGH_FP_ENGINES = {"semgrep", "dast", "nuclei"}
HIGH_FP_RULES = {
    "SOURCE_RISK_001",  # 来源风险过于宽泛
}

# 低严重性直接加分
LOW_SEVERITY_FP_MAP = {
    "info": 0.4,
    "low": 0.15,
    "medium": 0.0,
    "high": -0.2,
    "critical": -0.4,
}


class FalsePositiveDetector:
    """误报检测器：规则启发式 + 可选 ML 模型融合。"""

    def __init__(self, model_path: str | None = None):
        self._pipeline: Pipeline | None = None
        self._vectorizer: TfidfVectorizer | None = None
        self._classifier: LogisticRegression | None = None

        if model_path and Path(model_path).exists():
            self._load_model(model_path)
            logger.info("已加载 ML 模型: %s", model_path)

    # ── 公共 API ──────────────────────────────

    def predict(self, finding: Finding | dict[str, Any]) -> dict[str, Any]:
        """判断单条风险发现是否为误报。

        Returns:
            {
                "is_fp": bool,          # 是否判定为疑似误报
                "fp_probability": float, # 误报概率 (0.0 ~ 1.0)
                "explanation": str,      # 判定理由
                "source": str,           # "rule" | "ml"
            }
        """
        if isinstance(finding, Finding):
            finding = finding.model_dump()

        # 1. 规则评分
        rule_score = self._rule_score(finding)

        # 2. ML 评分（如果模型已加载）
        ml_score = None
        if self._classifier is not None and HAS_SKLEARN:
            try:
                features = self._extract_ml_features([finding])
                ml_score = self._classifier.predict_proba(features)[0, 1]
            except Exception as e:
                logger.debug("ML 预测失败: %s", e)

        # 3. 融合
        final_score = rule_score if ml_score is None else (rule_score * 0.4 + ml_score * 0.6)
        is_fp = final_score >= 0.5

        return {
            "is_fp": is_fp,
            "fp_probability": round(final_score, 4),
            "explanation": self._generate_explanation(finding, rule_score, ml_score, is_fp),
            "source": "ml" if ml_score is not None else "rule",
        }

    def predict_batch(self, findings: list[Finding | dict[str, Any]]) -> list[dict[str, Any]]:
        """批量判断。"""
        return [self.predict(f) for f in findings]

    def train(self, findings: list[dict[str, Any]], labels: list[int]) -> float:
        """训练 ML 模型。

        Args:
            findings: 特征数据列表
            labels: 标签列表 (0=真实漏洞, 1=误报)

        Returns:
            训练后的准确率
        """
        if not HAS_SKLEARN:
            raise RuntimeError("scikit-learn 未安装，无法训练 ML 模型")

        self._extract_ml_features(findings)
        self._classifier = LogisticRegression(
            max_iter=1000,
            class_weight="balanced",
            random_state=42,
        )
        self._pipeline = Pipeline([
            ("tfidf", TfidfVectorizer(max_features=500, ngram_range=(1, 2))),
            ("clf", self._classifier),
        ])

        # 提取文本特征
        texts = self._build_text_features(findings)
        self._pipeline.fit(texts, labels)
        accuracy = float(self._pipeline.score(texts, labels))
        logger.info("ML 模型训练完成, 准确率: %.4f", accuracy)
        return accuracy

    def save_model(self, model_path: str) -> str:
        """保存训练好的模型。"""
        if self._pipeline is None:
            raise RuntimeError("无已训练的模型可保存")
        path = Path(model_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        import joblib  # 延迟导入：仅持久化路径需要

        joblib.dump(self._pipeline, path)
        digest = _sha256_file(path)
        _digest_path(path).write_text(digest, encoding="utf-8")
        logger.info("模型已保存: %s (sha256=%s…)", model_path, digest[:12])
        return model_path

    def _load_model(self, model_path: str) -> None:
        """加载已训练的模型（先校验完整性再反序列化）。

        不再使用 ``pickle.load`` 直接加载：模型文件被替换/篡改时可被用于任意代码执行，
        因此写入时生成同目录 ``<模型>.sha256``，加载时逐字节校验；不一致则拒绝加载。

        Raises:
            ValueError: 校验文件存在但与模型文件不一致。
        """
        path = Path(model_path)
        digest_file = _digest_path(path)
        if digest_file.is_file():
            expected = digest_file.read_text(encoding="utf-8").strip()
            actual = _sha256_file(path)
            if expected and actual != expected:
                raise ValueError(
                    "模型文件完整性校验失败，拒绝加载（期望 "
                    f"{expected[:12]}…，实际 {actual[:12]}…）"
                )
        else:
            logger.warning("模型缺少完整性校验文件 %s，本次跳过校验（建议重新保存）", digest_file)

        import joblib

        self._pipeline = joblib.load(path)
        self._classifier = self._pipeline.named_steps.get("clf")
        self._vectorizer = self._pipeline.named_steps.get("tfidf")

    # ── 规则引擎 ──────────────────────────────

    def _rule_score(self, finding: dict[str, Any]) -> float:
        """基于启发式规则计算误报分数 (0.0 ~ 1.0)。"""
        score = 0.5  # 中性基准

        # 1. 严重性
        severity = (finding.get("severity") or "").lower()
        score += LOW_SEVERITY_FP_MAP.get(severity, 0.0)

        # 2. 引擎来源
        engine = (finding.get("extra_data") or {}).get("engine", "")
        if engine.lower() in HIGH_FP_ENGINES:
            score += 0.15

        # 3. 规则 ID
        rule_id = finding.get("rule_id", "")
        if rule_id in HIGH_FP_RULES:
            score += 0.3

        # 4. 描述关键词
        description = (finding.get("description") or "")
        description += " " + (finding.get("recommendation") or "")
        description_lower = description.lower()

        for pattern, weight in FALSE_POSITIVE_KEYWORDS:
            if re.search(pattern, description_lower):
                score += weight

        for pattern, weight in TRUE_POSITIVE_KEYWORDS:
            if re.search(pattern, description_lower):
                score -= weight

        # 5. 组件名称暗示
        comp_name = (finding.get("component_name") or "").lower()
        if any(kw in comp_name for kw in ["test", "mock", "fake", "stub"]):
            score += 0.2

        # 6. 存在 CVSS 较高分 → 更可能是真实漏洞
        extra = finding.get("extra_data") or {}
        cvss = extra.get("cvss", 0)
        if isinstance(cvss, (int, float)) and cvss >= 7.0:
            score -= 0.2

        return max(0.0, min(1.0, score))

    def _generate_explanation(
        self,
        finding: dict[str, Any],
        rule_score: float,
        ml_score: float | None,
        is_fp: bool,
    ) -> str:
        """生成判定理由。"""
        parts = []
        severity = (finding.get("severity") or "").lower()
        engine = (finding.get("extra_data") or {}).get("engine", "")

        if is_fp:
            if severity in ("info", "low"):
                parts.append(f"严重级别为 {severity}，误报可能性较高")
            if engine.lower() in HIGH_FP_ENGINES:
                parts.append(f"引擎 {engine} 历史误报率较高")
            parts.append(f"规则评分: {rule_score:.2f}")
            if ml_score is not None:
                parts.append(f"模型评分: {ml_score:.2f}")
        else:
            if severity in ("critical", "high"):
                parts.append(f"严重级别为 {severity}，需重视")
            parts.append(f"规则评分: {rule_score:.2f}")
            if ml_score is not None:
                parts.append(f"模型评分: {ml_score:.2f}")

        return "；".join(parts) if parts else "基于规则综合判定"

    # ── ML 特征工程 ───────────────────────────

    def _extract_ml_features(self, findings: list[dict[str, Any]]) -> np.ndarray:
        """提取数值特征用于 ML 模型。"""
        if not HAS_SKLEARN:
            raise RuntimeError("scikit-learn 未安装")

        features = []
        for f in findings:
            row = [
                self._severity_to_num(f.get("severity", "")),
                float((f.get("extra_data") or {}).get("cvss", 0)),
                1.0 if (f.get("extra_data") or {}).get("engine", "") in HIGH_FP_ENGINES else 0.0,
                1.0 if f.get("rule_id", "") in HIGH_FP_RULES else 0.0,
                self._text_complexity(f.get("description", "")),
            ]
            features.append(row)
        return np.array(features, dtype=np.float64)

    def _build_text_features(self, findings: list[dict[str, Any]]) -> list[str]:
        """构建文本特征。"""
        texts = []
        for f in findings:
            desc = f.get("description", "")
            rec = f.get("recommendation", "")
            comp = f.get("component_name", "")
            texts.append(f"{desc} {rec} {comp}")
        return texts

    @staticmethod
    def _severity_to_num(severity: str) -> float:
        return {"info": 0.0, "low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}.get(
            severity.lower(), 0.5
        )

    @staticmethod
    def _text_complexity(text: str) -> float:
        """文本复杂度：越长越可能是真实漏洞描述。"""
        length = len(text)
        if length > 500:
            return 1.0
        if length > 200:
            return 0.7
        if length > 50:
            return 0.4
        return 0.1


# ── 便捷工厂 ─────────────────────────────────

DEFAULT_MODEL_PATH = str(Path(__file__).parent / "models" / "fp_detector.pkl")


def create_detector(model_path: str | None = None) -> FalsePositiveDetector:
    """创建误报检测器实例。"""
    return FalsePositiveDetector(model_path or DEFAULT_MODEL_PATH)


def train_and_save(
    findings: list[dict[str, Any]],
    labels: list[int],
    model_path: str | None = None,
) -> FalsePositiveDetector:
    """训练模型并保存。"""
    detector = FalsePositiveDetector()
    detector.train(findings, labels)
    detector.save_model(model_path or DEFAULT_MODEL_PATH)
    return detector

# ---------------------------------------------------------------------------
# 平台配置驱动的检测器解析（修复缺陷 D11）
# ---------------------------------------------------------------------------
# 背景：原实现只在模块导入时 create_detector()，恒用未训练的 DEFAULT_MODEL_PATH，
# 既不读平台 AI 配置、也不随配置更新——接口因此永远返回规则兜底的 0.5，
# 却被界面当作「AI 判定」展示。此处按平台下发的配置解析，并把「为什么走了规则兜底」
# 显式返回给调用方。
_CONFIGURED: dict[str, object] = {"key": None, "detector": None, "at": 0.0}
_CONFIG_TTL_SECONDS = 30.0


def create_detector_from_config(
    ai_config: dict[str, Any] | None,
) -> tuple["FalsePositiveDetector | None", str]:
    """按平台 AI 配置解析误报检测器（带 TTL 缓存）。

    Args:
        ai_config: 平台下发的 AI 配置，键为 ``ai_enabled``/``ai_model_path``/``ai_threshold``；
            缺省或为空时视为「未配置模型」。

    Returns:
        ``(detector, reason)``：detector 为 None 表示只能走规则兜底，reason 为面向用户的原因说明
        （空串表示模型可用）。
    """
    config = ai_config or {}
    # 误报模型 ≠ 恶意包模型：后者是 transformer 目录，前者是本模块的 pickle 模型。
    # 因此优先取平台显式下发的 fp_model_path，缺省时回落到本模块内置默认路径。
    candidates = [str(config.get("fp_model_path") or "").strip(), str(DEFAULT_MODEL_PATH)]
    model_path = next((p for p in candidates if p and Path(p).is_file()), "")
    if not model_path:
        return None, (
            "未接入误报检测模型（平台未下发 fp_model_path，内置默认路径也无模型文件），"
            "以下结果由规则兜底给出（不代表 AI 判定）"
        )

    import time as _time

    threshold = str(config.get("ai_threshold") or "")
    key = (model_path, threshold)
    now = _time.time()
    cached = _CONFIGURED["detector"]
    if (
        cached is None
        or _CONFIGURED["key"] != key
        or now - float(_CONFIGURED["at"]) > _CONFIG_TTL_SECONDS
    ):
        try:
            detector = create_detector(model_path)
        except Exception as exc:  # noqa: BLE001 - 模型加载失败必须降级且可解释
            logger.warning("误报检测模型加载失败: %s (%s)", model_path, exc)
            return None, f"误报检测模型加载失败，已退回规则兜底：{exc}"
        _CONFIGURED.update(key=key, detector=detector, at=now)
        logger.info("误报检测器已按平台配置加载: %s", model_path)
    return _CONFIGURED["detector"], ""
