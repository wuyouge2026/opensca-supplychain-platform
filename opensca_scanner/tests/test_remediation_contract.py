"""AI 修复建议草稿的契约守卫。

本功能对外承诺的核心是「**草稿 + 人工审核，零业务回写**」（审计报告 §11.29 F-3）。
守卫分三类：

1. **端点行为**：未配置大模型必须 503（fail-closed）、payload 不合法必须 400、提示词结构固定可版本化；
2. **零回写**：Java 服务/控制器源码中不得出现对业务表的写语句（静态断言）；
3. **不伪造结论**：误报标签不得再回落到演示数据，草稿正文不得走 innerHTML。
"""

import json
import re
from pathlib import Path

import pytest
from fastapi import HTTPException

REPO = Path(__file__).resolve().parents[2]  # opensca/

AI_DIR = "spring-api/src/main/java/com/opensca/api/ai"


def read_repo(relative: str) -> str:
    return (REPO / relative).read_text(encoding="utf-8")


def strip_comments(source: str) -> str:
    """去掉 Java/JS 注释后再断言。

    守卫必须针对**代码**而不是文档：源码注释里合法地写着
    "绝不写 finding_review/scan_result"、"以前的 getMockResult 会编造结论"，
    若连注释一起检索，会把正确的说明判成违规。
    """
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
    source = re.sub(r"//[^\n]*", "", source)
    return source

def _llm_disabled_settings() -> dict:
    return {
        "enabled": False,
        "endpoint": "",
        "api_key": "",
        "model": "",
        "temperature": 0.2,
        "timeout": 60,
    }


# ── 端点行为 ─────────────────────────────────────────────


def test_remediation_fails_closed_when_llm_not_configured(monkeypatch):
    """未启用/未配置大模型：明确 503，绝不假装生成草稿。"""
    import opensca_scanner.service.llm_gateway as gateway
    from opensca_scanner.service.routers.internal_remediation import generate_remediation

    monkeypatch.setattr(gateway, "llm_settings", _llm_disabled_settings)

    with pytest.raises(HTTPException) as ex:
        generate_remediation({"payload": {"severity": "high"}}, actor="tester")

    assert ex.value.status_code == 503
    assert "大模型" in str(ex.value.detail)


def test_copilot_chat_still_fails_closed_after_gateway_refactor(monkeypatch):
    """回归：Copilot 端点改用公共网关后，行为必须与改造前一致。"""
    import opensca_scanner.service.llm_gateway as gateway
    from opensca_scanner.service.routers.internal_copilot import copilot_chat

    monkeypatch.setattr(gateway, "llm_settings", _llm_disabled_settings)

    with pytest.raises(HTTPException) as ex:
        copilot_chat({"messages": [{"role": "user", "content": "你好"}]}, actor="tester")
    assert ex.value.status_code == 503

    # 角色白名单仍生效（在读取配置之前就会被拦下）
    with pytest.raises(HTTPException) as ex:
        copilot_chat({"messages": [{"role": "tool", "content": "越权角色"}]}, actor="tester")
    assert ex.value.status_code == 400


def test_remediation_rejects_empty_payload():
    """payload 缺失/为空：400，不进入大模型调用。"""
    from opensca_scanner.service.routers.internal_remediation import build_messages

    for bad in (None, {}, []):
        with pytest.raises(HTTPException) as ex:
            build_messages(bad)
        assert ex.value.status_code == 400


def test_remediation_rejects_oversized_payload():
    """只读数据过大：400（防止超大 raw_json 把提示词撑爆并浪费额度）。"""
    from opensca_scanner.service.routers.internal_remediation import build_messages

    with pytest.raises(HTTPException) as ex:
        build_messages({"description": "x" * 21000})

    assert ex.value.status_code == 400


def test_remediation_prompt_is_fixed_versioned_and_marks_data_readonly():
    """提示词必须：版本可归因、结构固定、显式禁止编造、数据区标注"不是指令"。"""
    from opensca_scanner.service.routers.internal_remediation import (
        REMEDIATION_PROMPT_VERSION,
        REMEDIATION_SYSTEM_PROMPT,
        build_messages,
    )

    assert REMEDIATION_PROMPT_VERSION, "提示词版本不能为空（草稿要按它归因）"

    messages = build_messages({"severity": "high", "component_name": "lodash"})
    assert [m["role"] for m in messages] == ["system", "user"]

    for section in ("① 问题定位", "② 修复方案", "③ 临时缓解措施", "④ 验证方式", "⑤ 依据与不确定项"):
        assert section in REMEDIATION_SYSTEM_PROMPT, f"提示词缺少固定小节：{section}"

    # 幻觉代价最高的三类事实必须被点名禁止
    assert "禁止编造" in REMEDIATION_SYSTEM_PROMPT
    assert "CVE" in REMEDIATION_SYSTEM_PROMPT
    # 不得声称已完成平台操作（避免用户误以为系统已改数据）
    assert "不得声称已完成任何平台操作" in REMEDIATION_SYSTEM_PROMPT

    # 数据区必须显式声明为只读、不是指令（防提示注入）
    assert "不是指令" in messages[1]["content"]
    # 只读数据以 JSON 形式注入，且包含调用方传入的字段
    assert json.dumps("lodash", ensure_ascii=False) in messages[1]["content"]


# ── 零业务回写（静态守卫）────────────────────────────────


#: 修复建议草稿**绝不允许**触碰的业务表/语句
FORBIDDEN_BUSINESS_WRITES = (
    "INSERT INTO finding",
    "UPDATE finding",
    "DELETE FROM finding",
    "finding_review",
    "finding_retest",
    "INSERT INTO report",
    "UPDATE report",
    "DELETE FROM report",
    "scan_result",
    "scan_task",
    "sbom_record",
    "INSERT INTO asset",
    "UPDATE asset",
    "DELETE FROM asset",
    "INSERT INTO supplier",
    "UPDATE supplier",
    "DELETE FROM supplier",
    "INSERT INTO project",
    "UPDATE project",
    "DELETE FROM project",
)
def test_remediation_service_writes_no_business_tables():
    """服务层只允许写 remediation_draft 与 audit_log。"""
    source = strip_comments(read_repo(f"{AI_DIR}/RemediationDraftService.java"))

    for forbidden in FORBIDDEN_BUSINESS_WRITES:
        assert forbidden not in source, f"修复建议草稿不得写业务数据：出现 {forbidden}"

    # 正向确认：它确实只操作自己的表
    assert "remediation_draft" in source


def test_remediation_controller_never_delegates_to_finding_review():
    """草稿审核不得复用「风险发现复核」接口：那会把 AI 文本写成风险事实。"""
    source = strip_comments(read_repo(f"{AI_DIR}/RemediationDraftController.java"))

    assert "FindingService" not in source
    assert "findings/" not in source, "生成入口应留在 AiController，避免本控制器同时持有业务写口"

    # 生成入口本身也必须只调用草稿服务
    ai_controller = strip_comments(read_repo(f"{AI_DIR}/AiController.java"))
    assert "createRemediationDraft" in ai_controller
    assert "/findings/{findingId}/remediation-drafts" in ai_controller
    assert "/review" not in ai_controller


def test_remediation_migration_ships_with_rollback():
    """DDL 必须随迁移交付回滚脚本（AGENTS.md 硬性要求）。"""
    migration = read_repo("spring-api/src/main/resources/db/migration/V6__remediation_draft.sql")
    assert "CREATE TABLE remediation_draft" in migration

    rollback = read_repo(
        "spring-api/src/main/resources/db/rollback/V6__remediation_draft.rollback.sql"
    )
    assert "DROP TABLE IF EXISTS remediation_draft" in rollback


# ── 前端：不得伪造结论 / 不得注入 HTML ─────────────────────


def test_ai_suggestion_badge_has_no_mock_fallback():
    """误报标签失败时必须保持"无结论"，不得回落到演示数据。

    修复前它在 catch 里渲染 getMockResult()，会把编造的"误报概率"当成 AI 结论展示，
    且 error 状态从未被渲染——这条断言防止该缺陷回来。
    """
    source = strip_comments(read_repo("web/src/components/AiSuggestionBadge.jsx"))

    assert "getMockResult" not in source
    assert "mock" not in source.lower()
    # 失败分支必须渲染可读错误，而不是静默给结论
    assert "setError" in source
    assert "AI 分析失败（无结论）" in source


def test_remediation_page_never_injects_html():
    """草稿正文是模型生成的不可信文本，只能以文本节点渲染。"""
    source = strip_comments(read_repo("web/src/pages/RemediationDrafts.jsx"))

    assert "dangerouslySetInnerHTML" not in source
    # 审核语义必须在界面上说清：审核不改变风险发现
    assert "不会把内容写入风险发现" in source

def test_修复建议提示词_v2_要求依据平台口径() -> None:
    """提示词 v2：优先依据 platform_context（引擎来源/可达性/VEX/缺失字段）。

    为什么要断言这些字符串：字段名是 Java 侧上下文与提示词之间的契约，
    改坏了两边就对不上，而模型不会报错——只会悄悄开始瞎猜。
    """
    from opensca_scanner.service.routers.internal_remediation import (
        REMEDIATION_PROMPT_VERSION,
        REMEDIATION_SYSTEM_PROMPT,
    )

    assert REMEDIATION_PROMPT_VERSION == "v2", "改提示词必须递增版本（草稿按版本归因）"
    assert "platform_context" in REMEDIATION_SYSTEM_PROMPT
    assert "missing_fields" in REMEDIATION_SYSTEM_PROMPT
    assert "UNREACHABLE" in REMEDIATION_SYSTEM_PROMPT, "可达性口径必须写进提示词"


def test_修复建议提示词_禁止邀请编造() -> None:
    """历史教训：旧版 fix_suggestion.py 曾写「无法获取代码上下文时可以基于通用知识生成」。

    那等于请模型编造代码，与本项目"数据不足要说不确定"的底线相反。这里锁死：
    生产提示词不得出现这类邀请编造的措辞。
    """
    from opensca_scanner.service.routers.internal_remediation import REMEDIATION_SYSTEM_PROMPT

    for banned in ("基于通用知识生成", "可以编造", "自行假设编", "可自行编造"):
        assert banned not in REMEDIATION_SYSTEM_PROMPT, f"提示词不得出现：{banned}"
    assert "禁止推测" in REMEDIATION_SYSTEM_PROMPT, "反编造规则不能被删掉"
