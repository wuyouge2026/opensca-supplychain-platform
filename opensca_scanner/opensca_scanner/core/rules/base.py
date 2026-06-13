"""BaseRule 抽象基类。

所有风险检测规则的统一接口，采用策略模式（Strategy Pattern）。
"""

import json
import logging
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from opensca_scanner.core.models import Component, Finding

logger = logging.getLogger(__name__)


class BaseRule(ABC):
    """风险检测规则抽象基类。

    所有具体规则（恶意包检测、来源风险、版本策略、许可证合规等）
    必须继承此类并实现 analyze 方法。

    Attributes:
        rule_id: 规则唯一标识符
        rule_name: 规则名称
        category: 规则类别
        priority: 规则优先级（数值越小优先级越高）
    """

    rule_id: str = ""
    rule_name: str = ""
    category: str = ""
    priority: int = 100

    @abstractmethod
    def analyze(
        self, component: Component, context: dict[str, Any]
    ) -> list[Finding]:
        """分析组件并返回检测结果。

        Args:
            component: 待分析的组件
            context: 分析上下文（包含组件映射表等）

        Returns:
            检测到的 Finding 列表（空列表表示未发现问题）
        """
        ...

    @staticmethod
    def _load_json_db(
        cache_attr: str,
        file_path: str,
        instance: Any,
        label: str = "数据文件",
    ) -> list[dict[str, Any]]:
        """通用的 JSON 数据库加载方法。

        带缓存机制：首次加载后将结果存入 instance.<cache_attr>，
        后续调用直接返回缓存。

        Args:
            cache_attr: 实例上的缓存属性名（如 "_db", "_blacklist"）
            file_path: JSON 文件路径
            instance: 规则实例（self）
            label: 用于日志的标签名称

        Returns:
            JSON 解析后的列表，加载失败返回空列表
        """
        cached = getattr(instance, cache_attr, None)
        if cached is not None:
            return cached

        if not file_path:
            logger.warning(f"{label}路径未配置")
            setattr(instance, cache_attr, [])
            return []

        path = Path(file_path)
        if not path.exists():
            logger.warning(f"{label}文件不存在: {file_path}")
            setattr(instance, cache_attr, [])
            return []

        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, list):
                logger.warning(f"{label}格式异常，期望 JSON 数组: {file_path}")
                setattr(instance, cache_attr, [])
                return []
            setattr(instance, cache_attr, data)
            logger.info(f"已加载{label}: {file_path} ({len(data)} 条)")
            return data
        except (json.JSONDecodeError, OSError) as e:
            logger.warning(f"加载{label}失败: {file_path} - {e}")
            setattr(instance, cache_attr, [])
            return []
