"""自定义规则模块。

允许用户通过 YAML/JSON 文件定义风险检测规则，无需编写 Python 代码。
支持按组件名称、厂商、语言、许可证进行模式匹配。
"""

import json
import logging
import os
import re
from typing import Any

import yaml
from pydantic import BaseModel

from opensca_scanner.core.models import Component, Finding
from opensca_scanner.core.rules.base import BaseRule

logger = logging.getLogger(__name__)

# 支持的文件扩展名
SUPPORTED_EXTENSIONS = {".yaml", ".yml", ".json"}

# 匹配类型到 Component 属性的映射
MATCH_TYPE_FIELDS = {
    "component_name": "name",
    "vendor": "vendor",
    "language": "language",
    "license": None,  # 特殊处理：同时检查 license_name 和 license_spdx_id
}

# 匹配模式函数映射
MATCH_MODES = {
    "exact": lambda value, pattern: value == pattern,
    "contains": lambda value, pattern: pattern in value,
    "prefix": lambda value, pattern: value.startswith(pattern),
    "suffix": lambda value, pattern: value.endswith(pattern),
    "regex": lambda value, pattern: re.search(pattern, value) is not None,
}

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


class CustomRuleConfig(BaseModel):
    """自定义规则配置模型。"""
    rule_id: str
    rule_name: str
    category: str = "custom"
    severity: str = "medium"
    priority: int = 50
    description: str = ""
    recommendation: str = ""
    match: dict[str, str]  # {"type": "...", "pattern": "...", "mode": "..."}


class CustomRulesFile(BaseModel):
    """自定义规则文件顶层模型。"""
    rules: list[CustomRuleConfig]


class CustomRule(BaseRule):
    """自定义规则实现。

    基于 YAML/JSON 配置执行模式匹配，无需编写 Python 代码。
    """

    def __init__(
        self,
        rule_id: str,
        rule_name: str,
        category: str = "custom",
        severity: str = "medium",
        priority: int = 50,
        description: str = "",
        recommendation: str = "",
        match_type: str = "component_name",
        match_pattern: str = "",
        match_mode: str = "exact",
    ):
        self.rule_id = rule_id
        self.rule_name = rule_name
        self.category = category
        self.severity = severity if severity in VALID_SEVERITIES else "medium"
        self.priority = priority
        self._description = description
        self._recommendation = recommendation
        self._match_type = match_type
        self._match_pattern = match_pattern
        self._match_mode = match_mode

    def analyze(
        self, component: Component, context: dict[str, Any]
    ) -> list[Finding]:
        """对组件执行自定义规则匹配。

        Args:
            component: 待分析的组件
            context: 分析上下文

        Returns:
            匹配成功时返回包含一个 Finding 的列表，否则空列表
        """
        field = MATCH_TYPE_FIELDS.get(self._match_type)
        if field:
            # 普通字段匹配
            value = getattr(component, field, "")
            if not value:
                return []
        elif self._match_type == "license":
            # license 特殊处理：检查两个字段
            value = component.license_name or component.license_spdx_id or ""
        else:
            logger.warning(f"未知的匹配类型: {self._match_type}")
            return []

        match_func = MATCH_MODES.get(self._match_mode)
        if not match_func:
            logger.warning(f"未知的匹配模式: {self._match_mode}")
            return []

        if not match_func(value, self._match_pattern):
            return []

        # 模板变量替换
        description = self._format_template(self._description, component)
        recommendation = self._format_template(self._recommendation, component)

        return [
            Finding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                category=self.category,
                severity=self.severity,
                description=description,
                recommendation=recommendation,
                extra_data={
                    "match_type": self._match_type,
                    "match_pattern": self._match_pattern,
                    "match_mode": self._match_mode,
                    "matched_value": value,
                },
                component_name=component.name,
                component_version=component.version,
            )
        ]

    @staticmethod
    def _format_template(template: str, component: Component) -> str:
        """替换模板变量为组件实际值。

        Args:
            template: 包含 {{变量}} 的模板字符串
            component: 组件对象

        Returns:
            替换后的字符串
        """
        return template.replace("{{name}}", component.name)\
                       .replace("{{version}}", component.version)\
                       .replace("{{vendor}}", component.vendor)\
                       .replace("{{language}}", component.language)


class CustomRuleLoader:
    """自定义规则加载器。

    扫描指定目录下的 YAML/JSON 文件，解析并创建 CustomRule 实例。
    """

    def __init__(self, rules_dir: str):
        """初始化加载器。

        Args:
            rules_dir: 自定义规则文件目录路径
        """
        self.rules_dir = rules_dir

    def load_all(self) -> list[CustomRule]:
        """加载目录下所有自定义规则文件。

        Returns:
            CustomRule 实例列表

        Raises:
            FileNotFoundError: 目录不存在
        """
        if not os.path.isdir(self.rules_dir):
            raise FileNotFoundError(f"自定义规则目录不存在: {self.rules_dir}")

        rules: list[CustomRule] = []
        for filename in sorted(os.listdir(self.rules_dir)):
            ext = os.path.splitext(filename)[1].lower()
            if ext not in SUPPORTED_EXTENSIONS:
                continue

            filepath = os.path.join(self.rules_dir, filename)
            try:
                file_rules = self._load_file(filepath)
                rules.extend(file_rules)
                logger.info(
                    f"已加载自定义规则文件: {filename} "
                    f"({len(file_rules)} 条规则)"
                )
            except Exception as e:
                logger.warning(f"加载自定义规则文件失败 {filename}: {e}")

        return rules

    def _load_file(self, filepath: str) -> list[CustomRule]:
        """加载单个规则文件。

        Args:
            filepath: 文件路径

        Returns:
            CustomRule 实例列表
        """
        with open(filepath, "r", encoding="utf-8") as f:
            content = f.read()

        ext = os.path.splitext(filepath)[1].lower()
        if ext == ".json":
            data = json.loads(content)
        else:
            data = yaml.safe_load(content)

        if not data or "rules" not in data:
            logger.warning(f"自定义规则文件缺少 rules 字段: {filepath}")
            return []

        configs = CustomRulesFile(**data)
        rules: list[CustomRule] = []
        for cfg in configs.rules:
            rules.append(
                CustomRule(
                    rule_id=cfg.rule_id,
                    rule_name=cfg.rule_name,
                    category=cfg.category,
                    severity=cfg.severity,
                    priority=cfg.priority,
                    description=cfg.description,
                    recommendation=cfg.recommendation,
                    match_type=cfg.match.get("type", "component_name"),
                    match_pattern=cfg.match.get("pattern", ""),
                    match_mode=cfg.match.get("mode", "exact"),
                )
            )
        return rules
