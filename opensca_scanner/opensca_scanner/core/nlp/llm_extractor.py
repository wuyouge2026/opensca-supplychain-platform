"""LLM 辅助版本范围抽取。

对正则无法解析的 CVE 描述，使用 LLM API 提取 affected 版本信息。
支持 DeepSeek / OpenAI 兼容接口。
"""

import hashlib
import json
import logging
import os
import re
import sqlite3
from pathlib import Path
from typing import Any

import requests

from opensca_scanner.core.llm_egress import LlmEgressError, assert_egress_allowed

logger = logging.getLogger(__name__)

# LLM 提取版本信息的 prompt 模板
VERSION_EXTRACT_PROMPT = """你是一个 CVE 版本范围提取专家。
从以下 CVE 描述中提取受影响的版本范围。

描述：{description}

请返回 JSON 格式（如无法提取则返回空列表）：
{{"affected_ranges": [{{"start": "x", "end": "y"}}], "fixed_versions": ["x"]}}
只返回 JSON，不要其他文字。"""


class LLMExtractor:
    """LLM 辅助版本范围提取器。

    作为 VersionRangeExtractor 的正则方法失败后的回退方案。
    支持 DeepSeek / OpenAI 兼容接口，带 SQLite 缓存。

    Attributes:
        api_key: LLM API Key
        api_endpoint: API 端点 URL
        model: 模型名称
        max_retries: 最大重试次数
    """

    def __init__(
        self,
        api_key: str = "",
        api_endpoint: str = "https://api.deepseek.com/v1/chat/completions",
        model: str = "deepseek-chat",
        cache_path: str = "",
        max_retries: int = 2,
    ):
        self.api_key = api_key or os.environ.get("LLM_API_KEY", "")
        self.api_endpoint = api_endpoint
        self.model = model
        self.max_retries = max_retries
        self._cache_conn = None
        self._init_cache(cache_path)

    def _init_cache(self, cache_path: str):
        """初始化 SQLite 缓存。"""
        if not cache_path:
            cache_path = os.path.join(str(Path.home()), ".opensca", "llm_cache.sqlite")
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        self._cache_conn = sqlite3.connect(cache_path)
        self._cache_conn.execute(
            "CREATE TABLE IF NOT EXISTS llm_cache ("
            "query_hash TEXT PRIMARY KEY, response TEXT, created_at TEXT DEFAULT (datetime('now')))"
        )
        self._cache_conn.commit()

    def extract(self, description: str) -> dict[str, Any]:
        """从 CVE 描述中提取版本区间。

        Args:
            description: CVE 描述文本

        Returns:
            {"affected_ranges": [...], "fixed_versions": [...], "source": "llm"}
            或 {"affected_ranges": [], "fixed_versions": [], "source": "llm", "error": "..."}
        """
        if not self.api_key:
            return {"affected_ranges": [], "fixed_versions": [], "source": "llm", "error": "API key 未配置"}

        # 检查缓存
        query_hash = hashlib.md5(description.encode()).hexdigest()  # noqa: S324
        cached = self._cache_conn.execute(
            "SELECT response FROM llm_cache WHERE query_hash = ?", (query_hash,)
        ).fetchone()
        if cached:
            try:
                return json.loads(cached[0])
            except json.JSONDecodeError:
                pass

        # 出口门禁（问题清单第 9 项）：命中缓存不涉及外发，放行；真正要联网前必须过闸。
        try:
            assert_egress_allowed(self.api_endpoint)
        except LlmEgressError as exc:
            return {
                "affected_ranges": [],
                "fixed_versions": [],
                "source": "llm",
                "error": f"LLM 出口未放行：{exc}",
            }

        # 调用 LLM
        for attempt in range(self.max_retries):
            try:
                response = self._call_llm(description)
                if response:
                    response["source"] = "llm"
                    # 缓存
                    self._cache_conn.execute(
                        "INSERT OR REPLACE INTO llm_cache (query_hash, response) VALUES (?, ?)",
                        (query_hash, json.dumps(response, ensure_ascii=False)),
                    )
                    self._cache_conn.commit()
                    return response
            except Exception as e:
                logger.warning(f"LLM 调用失败（第 {attempt + 1} 次）: {e}")

        return {"affected_ranges": [], "fixed_versions": [], "source": "llm", "error": "LLM 调用失败"}

    def _call_llm(self, description: str) -> dict | None:
        """调用 LLM API。

        Args:
            description: 描述文本

        Returns:
            解析后的 JSON 字典，或 None
        """
        prompt = VERSION_EXTRACT_PROMPT.format(description=description[:1000])

        response = requests.post(
            self.api_endpoint,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": self.model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.1,
                "max_tokens": 200,
            },
            timeout=30,
        )
        response.raise_for_status()

        data = response.json()
        content = data["choices"][0]["message"]["content"]

        # 解析 JSON 响应
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            # 尝试提取 JSON 块
            match = re.search(r'\{.*\}', content, re.DOTALL)
            if match:
                return json.loads(match.group())
            return None

    def close(self):
        """关闭缓存连接。"""
        if self._cache_conn:
            self._cache_conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
