"""主路径 fixture 回归：依赖清单 → 组件 → 依赖类规则产出。

**为什么需要它**：本轮现场修复（scan 57 → 58）暴露的根因不是"引擎不会解析锁文件"，
而是**顺序**——组件清单在规则之后才建好，规则一次都没被调用。这条主路径此前没有自动化护栏：
单测都在测单个函数，没人钉住"从依赖文档一路走到规则产出"。

这里用多生态的依赖文档样例把整条链钉住（npm / PyPI / Maven / Go / Cargo + 边界样例），
**完全离线**、不依赖 trivy 二进制、不需要容器，因此可以进 CI。

样例是**手写**的（形状依据 CycloneDX 规范与 trivy 的 cyclonedx 输出字段），不是真实扫描抓取物；
真实链路的端到端证据见 scan 57/58 与 docs/decisions。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opensca_scanner.cli.scan_engine import (
    backfill_components_from_findings,
    component_findings_from_dependency_document,
)
from opensca_scanner.core.models import Component, OpenSCAResult
from opensca_scanner.core.pipeline import create_default_pipeline

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cyclonedx" / "dependency-documents.json"

ECOSYSTEMS = {
    "npm": {("axios", "0.21.1"), ("lodash", "4.17.11"), ("app", "1.0.0")},
    "pypi": {("requests", "2.28.0"), ("urllib3", "1.26.5")},
    "maven": {("org.apache.logging.log4j:log4j-core", "2.14.1")},
    "golang": {("golang.org/x/net", "0.16.0")},
    "cargo": {("time", "0.2.25")},
}


@pytest.fixture(scope="module")
def documents() -> dict:
    return json.loads(FIXTURES.read_text(encoding="utf-8"))


def _components_from(document: dict) -> list[Component]:
    """走生产路径：依赖文档 → 占位发现 → 组件清单（用的就是 scan_engine 里那两个函数）。"""
    findings = component_findings_from_dependency_document(document)
    return [ec.component for ec in backfill_components_from_findings([], findings)]


# ── 1) 字段契约：各生态都能抽出组件 ──────────────────────────────

@pytest.mark.parametrize("ecosystem", sorted(ECOSYSTEMS))
def test_每个生态都能抽出组件(documents: dict, ecosystem: str) -> None:
    components = _components_from(documents[ecosystem])

    assert {(c.name, c.version) for c in components} == ECOSYSTEMS[ecosystem]


def test_purl_与_language_被带过来(documents: dict) -> None:
    axios = next(c for c in _components_from(documents["npm"]) if c.name == "axios")

    assert axios.purl == "pkg:npm/axios@0.21.1"
    assert axios.language == "npm"  # 来自 CycloneDX 的 type 字段


# ── 2) 边界：坏数据不造组件、不抛异常 ─────────────────────────────

def test_边界样例只保留合法组件(documents: dict) -> None:
    names = {c.name for c in _components_from(documents["edge_cases"])}

    # 无 name / 非 dict 项 / name 为空 → 丢弃；无版本、无 purl 但 name 合法的项保留
    assert names == {"no-version-pkg", "no-purl-pkg", "keep-me"}


def test_空与非法输入产出空组件(documents: dict) -> None:
    assert _components_from(documents["empty"]) == []
    assert component_findings_from_dependency_document({}) == []
    assert component_findings_from_dependency_document(None) == []


def test_重复注入不会产生重复组件(documents: dict) -> None:
    """同一份依赖文档注入两次不应翻倍——这是"规则前后各调一次"能成立的前提。"""
    findings = component_findings_from_dependency_document(documents["npm"])

    once = backfill_components_from_findings([], findings)
    twice = backfill_components_from_findings(once, findings)

    assert len(once) == len(twice) == 3


# ── 3) 主路径的验收点：组件到手后规则真的产出 ────────────────────

def _pipeline(tmp_path, monkeypatch):
    # 空规则目录 → 用内置 EOL 表，离线可复现，不依赖现场 libpack
    monkeypatch.setenv("OPENSCA_RULES_DIR", str(tmp_path))
    return create_default_pipeline(enable_lifecycle_check=True)


def test_组件到手后生命周期规则产出_eol(documents: dict, tmp_path, monkeypatch) -> None:
    """axios 0.21.1 < 内置 EOL 表 max_safe_version(0.27.0)，必须命中 LIFECYCLE-EOL。"""
    pipeline = _pipeline(tmp_path, monkeypatch)
    components = _components_from(documents["npm"])

    _, findings = pipeline.run(OpenSCAResult(components=components))

    assert {"LIFECYCLE-EOL"} & {f.rule_id for f in findings}, [f.rule_id for f in findings]


def test_组件为空时规则一次都不被调用(tmp_path, monkeypatch) -> None:
    """红线：没有组件 = 没有产出。这条断言就是"依赖解析线"存在的理由，别在重构中丢掉。"""
    pipeline = _pipeline(tmp_path, monkeypatch)

    _, findings = pipeline.run(OpenSCAResult(components=[]))

    assert findings == []
