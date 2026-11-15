"""AI 自动修复建议生成模块。

对高风险漏洞，使用 LLM 生成修复代码片段和建议。
支持 DeepSeek / OpenAI / Qwen 兼容接口。
"""

import json
import logging
import os
import re
from typing import Any

import requests

from opensca_scanner.core.llm_egress import LlmEgressError, assert_egress_allowed

logger = logging.getLogger(__name__)

# ── Prompt 模板 ──────────────────────────────

FIX_SUGGESTION_PROMPT = """你是一个安全修复专家。请根据以下漏洞信息，生成具体的修复建议。

## 漏洞信息
- **漏洞名称**: {vulnerability_name}
- **漏洞ID**: {vulnerability_id}
- **严重性**: {severity}
- **CWE**: {cwe_id}
- **影响组件**: {component_name} {component_version}
- **修复版本**: {fixed_version}
- **漏洞描述**: {description}
- **当前修复建议**: {recommendation}

## 代码上下文
{code_context}

## 要求
请返回一个 JSON 对象，包含以下字段：
```json
{{
  "summary": "修复方案概述（1-2句话）",
  "steps": ["步骤1", "步骤2", ...],
  "code_example": {{
    "language": "python",
    "before": "修复前的代码片段（如有）",
    "after": "修复后的代码片段"
  }},
  "references": ["参考链接1", "参考链接2"]
}}
```

只返回 JSON，不要其他文字。若没有代码上下文，code_example 的 before/after 留空字符串，并在 summary/steps 里说明"缺少代码上下文，无法给出代码片段"；禁止凭通用知识编造具体代码。"""


class FixSuggestionGenerator:
    """AI 修复建议生成器。

    通过 LLM API 生成针对特定漏洞的修复代码和建议。
    内置回退方案（API 不可用时使用规则模板）。
    """

    def __init__(
        self,
        api_key: str = "",
        api_endpoint: str = "",
        model: str = "",
        max_retries: int = 2,
    ):
        self.api_key = api_key or os.getenv("LLM_API_KEY", "")
        self.api_endpoint = (
            api_endpoint
            or os.getenv("LLM_ENDPOINT", "")
            or "https://api.deepseek.com/v1/chat/completions"
        )
        self.model = model or os.getenv("LLM_MODEL", "deepseek-chat")
        self.max_retries = max_retries

    # ── 公开 API ──────────────────────────────

    def generate(
        self,
        vulnerability_id: str = "",
        vulnerability_name: str = "",
        severity: str = "",
        description: str = "",
        recommendation: str = "",
        component_name: str = "",
        component_version: str = "",
        fixed_version: str = "",
        cwe_id: str = "",
        code_context: str = "",
    ) -> dict[str, Any]:
        """生成修复建议。

        Returns:
            {
                "summary": str,
                "steps": list[str],
                "code_example": {"language": str, "before": str, "after": str},
                "references": list[str],
                "source": "llm" | "fallback",
            }
        """
        # 尝试 LLM（先过出口门禁：CVE 描述/代码片段属外发数据，默认拒绝）
        egress_blocked = ""
        if self.api_key:
            try:
                assert_egress_allowed(self.api_endpoint)
            except LlmEgressError as exc:
                egress_blocked = f"LLM 出口未放行：{exc}"
                logger.warning("AI 修复建议不调用 LLM（出口未放行）: %s", exc)
            if not egress_blocked:
                try:
                    result = self._call_llm(
                        vulnerability_id=vulnerability_id,
                        vulnerability_name=vulnerability_name,
                        severity=severity,
                        description=description,
                        recommendation=recommendation,
                        component_name=component_name,
                        component_version=component_version,
                        fixed_version=fixed_version,
                        cwe_id=cwe_id,
                        code_context=code_context,
                    )
                    if result:
                        result["source"] = "llm"
                        return result
                except Exception as e:
                    logger.warning("LLM 修复建议生成失败: %s", e)

        # 回退：基于规则模板
        fallback = self._fallback_suggestion(
            vulnerability_name=vulnerability_name,
            severity=severity,
            description=description,
            recommendation=recommendation,
            component_name=component_name,
            component_version=component_version,
            fixed_version=fixed_version,
        )
        if egress_blocked:
            # 如实标注降级原因：用户看到的是"出口未放行"，不是"没有建议"
            fallback["egress_blocked"] = egress_blocked
        return fallback

    def batch_generate(
        self, vulnerabilities: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """批量生成修复建议。"""
        return [self.generate(**v) for v in vulnerabilities]

    # ── LLM 调用 ──────────────────────────────

    def _call_llm(self, **kwargs) -> dict[str, Any] | None:
        """调用 LLM API 生成修复建议。"""
        prompt = FIX_SUGGESTION_PROMPT.format(**kwargs)

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "你是一个安全修复专家，输出严格的 JSON。"},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.3,
            "max_tokens": 2000,
            "response_format": {"type": "json_object"},
        }

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        for attempt in range(self.max_retries):
            try:
                resp = requests.post(
                    self.api_endpoint,
                    json=payload,
                    headers=headers,
                    timeout=60,
                )
                if resp.status_code != 200:
                    logger.warning(
                        "LLM API 返回 %d (尝试 %d/%d): %s",
                        resp.status_code,
                        attempt + 1,
                        self.max_retries,
                        resp.text[:200],
                    )
                    continue

                data = resp.json()
                content = data.get("choices", [{}])[0].get("message", {}).get("content", "")

                # 解析 JSON
                return self._parse_response(content, kwargs.get("component_name", ""))

            except requests.Timeout:
                logger.warning("LLM API 超时 (尝试 %d/%d)", attempt + 1, self.max_retries)
            except Exception as e:
                logger.warning("LLM API 错误 (尝试 %d/%d): %s", attempt + 1, self.max_retries, e)

        return None

    @staticmethod
    def _parse_response(content: str, component_name: str) -> dict[str, Any] | None:
        """解析 LLM 返回的 JSON。"""
        # 尝试直接解析
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            pass

        # 尝试从 markdown 代码块中提取
        match = re.search(r"```(?:json)?\s*([\s\S]*?)```", content)
        if match:
            try:
                return json.loads(match.group(1))
            except json.JSONDecodeError:
                pass

        return None

    # ── 回退方案 ──────────────────────────────

    @staticmethod
    def _fallback_suggestion(
        vulnerability_name: str = "",
        severity: str = "",
        description: str = "",
        recommendation: str = "",
        component_name: str = "",
        component_version: str = "",
        fixed_version: str = "",
    ) -> dict[str, Any]:
        """基于规则模板生成修复建议（API 不可用时）。"""
        steps = []

        # 生成通用步骤
        if fixed_version:
            steps.append(f"将 {component_name} 从 {component_version or '当前版本'} 升级到 {fixed_version}")
        else:
            steps.append(f"更新 {component_name} 到最新稳定版本")

        if recommendation:
            steps.append(recommendation)

        steps.append("运行完整扫描验证修复是否生效")
        steps.append("更新依赖锁定文件并重新构建项目")

        # 语言检测
        language = _detect_language_from_component(component_name)

        return {
            "summary": f"修复 {vulnerability_name or '安全漏洞'}: 升级依赖并验证",
            "steps": steps,
            "code_example": {
                "language": language,
                "before": "",
                "after": _generate_upgrade_snippet(component_name, component_version, fixed_version, language),
            },
            "references": [
                f"https://nvd.nist.gov/vuln/detail/{component_name}" if component_name else "",
            ],
            "source": "fallback",
        }


# ── 辅助函数 ─────────────────────────────────


def _detect_language_from_component(component_name: str) -> str:
    """根据组件名推断语言。"""
    name = component_name.lower()
    # Python 生态
    if any(kw in name for kw in ["pip", "setuptools", "django", "flask", "py", "python"]):
        return "python"
    # JavaScript/Node 生态
    if any(kw in name for kw in ["npm", "node", "react", "vue", "angular", "js", "ts",
                                  "lodash", "axios", "express", "webpack", "babel",
                                  "eslint", "prettier", "jest", "mocha", "chai"]):
        return "javascript"
    # Java 生态
    if any(kw in name for kw in ["maven", "spring", "java", "jdk", "tomcat", "jar",
                                  "log4j", "logback", "slf4j", "jackson", "hibernate",
                                  "mybatis", "struts", "guava", "commons", "netty"]):
        return "java"
    # Go 生态
    if any(kw in name for kw in ["go", "golang"]):
        return "go"
    # .NET 生态
    if any(kw in name for kw in ["nuget", "dotnet", "csharp", "asp", "netcore"]):
        return "csharp"
    return "text"


def _generate_upgrade_snippet(
    name: str, current_version: str, fixed_version: str, language: str
) -> str:
    """生成版本升级的代码片段。"""
    if not name:
        return ""

    snippets = {
        "python": f"""# requirements.txt / pyproject.toml
# 将 {name} 升级到 {fixed_version or 'latest'}
{name}=={fixed_version or '*'}

# 或使用 pip
# pip install --upgrade {name}=={fixed_version or 'latest'}""",

        "javascript": f"""// package.json
// 将 {name} 升级到 {fixed_version or 'latest'}
"dependencies": {{
  "{name}": "^{fixed_version or '*'}"
}}

// 或使用 npm
// npm install {name}@{fixed_version or 'latest'}""",

        "java": f"""<!-- pom.xml (Maven) -->
<!-- 将 {name} 升级到 {fixed_version or 'latest'} -->
<dependency>
    <groupId>{name.split(':')[0] if ':' in name else 'group'}</groupId>
    <artifactId>{name.split(':')[-1] if ':' in name else name}</artifactId>
    <version>{fixed_version or 'latest'}</version>
</dependency>""",

        "go": f"""// go.mod
// 将 {name} 升级到 {fixed_version or 'latest'}
require (
    {name} {fixed_version or 'latest'}
)

// 或使用 go get
// go get {name}@{fixed_version or 'latest'}""",

        "csharp": f"""<!-- .csproj -->
<PackageReference Include="{name}" Version="{fixed_version or '*'}" />""",

        "text": f"升级 {name} 到 {fixed_version or 'latest'}",
    }

    return snippets.get(language, snippets["text"])


# ── 便捷工厂 ─────────────────────────────────


def create_fix_generator() -> FixSuggestionGenerator:
    """从环境变量创建修复建议生成器。"""
    return FixSuggestionGenerator()
