"""恶意包库只能收「恶意包」公告，不能把整生态的漏洞公告都收进来。

背景（任务 90 人工复核）：libpack 的 malicious 刷新走的是 OSV 的
``osv-vulnerabilities/<eco>/all.zip``，那是**该生态全部公告**（CVE/GHSA 也在内），
不是恶意包子集。结果 ``canvas`` 命中了真实的 canvas DoS 公告
（GHSA-vpq5-4rc8-c222）、``is-url`` 命中 ReDoS、``node-fetch`` / ``pdfjs-dist``
/ ``tesseract.js`` 各命中一条普通漏洞公告——5 条 critical 全部落在"有漏洞的
合法包"上，而恶意包规则本该只回答"这个包本身是不是恶意软件"。

OSV 的恶意包公告 ID 统一是 ``MAL-YYYY-NNNN``，按 ID 前缀过滤即可把两类分开。
"""

from __future__ import annotations

import io
import json
import zipfile

from opensca_scanner.core.intel.libpack_refresh import map_osv_malicious


def _zip_of(advisories: list[dict]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
        for i, adv in enumerate(advisories):
            zf.writestr(f'{adv.get("id", i)}.json', json.dumps(adv))
    return buf.getvalue()


def _adv(adv_id: str, name: str, ecosystem: str = 'npm') -> dict:
    return {
        'id': adv_id,
        'summary': f'{name} issue',
        'affected': [{'package': {'ecosystem': ecosystem, 'name': name}}],
    }


class TestOnlyMaliciousIdsAreKept:
    def test_ghsa_advisory_is_excluded(self) -> None:
        """普通漏洞公告（GHSA/CVE）不是恶意包，必须排除。"""
        data = _zip_of([
            _adv('GHSA-vpq5-4rc8-c222', 'canvas'),
            _adv('GHSA-p9w8-2mpq-49h9', 'is-url'),
        ])
        assert map_osv_malicious(data) == []

    def test_mal_advisory_is_kept(self) -> None:
        data = _zip_of([_adv('MAL-2022-5733', 'regenerator-runtime')])
        entries = map_osv_malicious(data)
        assert [e['name'] for e in entries] == ['regenerator-runtime']
        assert entries[0]['source'] == 'OSV-MALICIOUS'

    def test_mixed_feed_keeps_only_mal(self) -> None:
        """真实场景：同一个 all.zip 里两类混杂，只保留 MAL-*。"""
        data = _zip_of([
            _adv('GHSA-aaaa-bbbb-cccc', 'node-fetch'),
            _adv('MAL-2024-0001', 'evil-pkg'),
            _adv('CVE-2025-1111', 'pdfjs-dist'),
        ])
        entries = map_osv_malicious(data)
        assert [e['name'] for e in entries] == ['evil-pkg']

    def test_mal_advisory_without_affected_is_skipped(self) -> None:
        data = _zip_of([{'id': 'MAL-2024-0002', 'summary': 'no affected'}])
        assert map_osv_malicious(data) == []
