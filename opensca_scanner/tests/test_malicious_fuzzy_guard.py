"""模糊匹配不能把「被仿冒的正品」判成恶意包。

背景（任务 90 复核）：``regenerator-runtime@0.13.11`` 被判恶意包，命中记录是
``MAL-2022-5733``，而该记录针对的是仿冒包 **``regeneraor-runteime``**
（错拼），两者 Levenshtein 距离恰好 2，因而走模糊匹配命中——
**命中的是正品本身**。黑名单收录的是"冒充者"，拿正品名字去和冒充者做模糊匹配
必然命中，逻辑反了：真正的仿冒包（名字与黑名单条目一致）走精确匹配就能抓到。

规则修正：
1. 组件名等于条目的 ``target``（被仿冒的正品）时，模糊匹配一律跳过；
2. 模糊匹配只对声明了 ``target`` 的策划型条目生效（OSV 来源的 MAL-* 条目
   target 为空，只做精确匹配，避免拿 24 万条名字互相模糊碰撞）。
"""

from __future__ import annotations

import json

from opensca_scanner.core.models import Component
from opensca_scanner.core.rules.malicious import MaliciousRule


def _rule(tmp_path, entries: list[dict]) -> MaliciousRule:
    p = tmp_path / 'malicious.json'
    p.write_text(json.dumps(entries, ensure_ascii=False), encoding='utf-8')
    return MaliciousRule(blacklist_path=str(p))


def _comp(name: str) -> Component:
    return Component(name=name, version='1.0.0', language='javascript')


TYPO_ENTRY = {
    'name': 'regeneraor-runteime',
    'product': 'regeneraor-runteime',
    'type': 'typosquatting',
    'language': 'npm',
    'target': 'regenerator-runtime',
    'severity': 'critical',
    'source': 'OSV-MALICIOUS',
    'reference': 'https://osv.dev/vulnerability/MAL-2022-5733',
}

# OSV 来源条目：没有 target 字段
OSV_ENTRY = {
    'name': 'regeneraor-runteime',
    'product': 'regeneraor-runteime',
    'type': 'osv-malicious',
    'language': 'npm',
    'target': '',
    'severity': 'critical',
    'source': 'OSV-MALICIOUS',
    'reference': 'https://osv.dev/vulnerability/MAL-2022-5733',
}


class TestFuzzyMustNotFlagTheOriginal:
    def test_original_package_is_not_flagged_when_target_declared(self, tmp_path) -> None:
        """正品 regenerator-runtime 不应因"存在仿冒包"被判恶意。"""
        rule = _rule(tmp_path, [TYPO_ENTRY])
        findings = rule.analyze(_comp('regenerator-runtime'), {})
        assert findings == []

    def test_typosquat_itself_still_flagged_by_exact_match(self, tmp_path) -> None:
        rule = _rule(tmp_path, [TYPO_ENTRY])
        findings = rule.analyze(_comp('regeneraor-runteime'), {})
        assert len(findings) == 1
        assert findings[0].extra_data['match_type'] == 'exact'

    def test_unknown_variant_still_caught_by_fuzzy(self, tmp_path) -> None:
        """未收录的变体（与条目名字差 1 个字符、且不是正品）仍需模糊命中。"""
        rule = _rule(tmp_path, [TYPO_ENTRY])
        findings = rule.analyze(_comp('regeneraor-runteim3'), {})
        assert len(findings) == 1
        assert findings[0].extra_data['match_type'] == 'fuzzy'

    def test_osv_entry_without_target_uses_exact_only(self, tmp_path) -> None:
        """OSV 条目（target 为空）不做模糊，避免与 24 万条名字互相碰撞。"""
        rule = _rule(tmp_path, [OSV_ENTRY])
        assert rule.analyze(_comp('regenerator-runtime'), {}) == []
        # 精确命中仍然生效
        assert len(rule.analyze(_comp('regeneraor-runteime'), {})) == 1

    def test_fuzzy_still_works_for_curated_target_mismatch(self, tmp_path) -> None:
        """策划型条目：组件既不是条目名也不是正品 → 模糊仍生效。"""
        rule = _rule(tmp_path, [TYPO_ENTRY])
        findings = rule.analyze(_comp('regeneraor-runteim'), {})
        assert len(findings) == 1
        assert findings[0].extra_data['match_type'] == 'fuzzy'
