#!/usr/bin/env python3
"""生成"生产级指纹库"的采集目标清单（目标来源必须真实可复核）。

**为什么要有这个脚本**：种子样本靠手写清单只能到几十条，而命中率的上限就是清单规模。
但"扩到几千条"不能靠拍脑袋列名字——每个目标都要能回答"为什么采它"。因此从**公开、可引用**
的来源生成：

| 生态 | 来源 | 为什么用它 |
|---|---|---|
| pypi | `hugovk.github.io/top-pypi-packages`（PyPI 真实下载排行，约 1.5 万条） | 有下载量做依据，不是"我觉得常用" |
| maven | Maven Central 上的 Spring Boot BOM（`spring-boot-dependencies`） | 真实工程里大多数 Java 应用的托管依赖集合 |
| npm | 保留人工清单（`binary-fingerprint-targets.json`） | npm 主包普遍不带二进制，靠平台子包定向补，不适合按下载量摊 |

每个目标都会带 `sourceNote`（来源 + 排名 + 下载量或 BOM 版本），便于审核"为什么有这一条"。

用法：
    python scripts/gen_binary_fingerprint_targets.py --pypi-top 2000 --out scripts/binary-fingerprint-targets.full.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

USER_AGENT = "OpenSCA-fingerprint-targets/1.0 (+offline supply-chain assessment)"
TOP_PYPI_URL = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
SPRING_BOM_URL = (
    "https://repo1.maven.org/maven2/org/springframework/boot/spring-boot-dependencies/{version}/"
    "spring-boot-dependencies-{version}.pom"
)
#: 只在 BOM 里出现、但作为「被管理坐标」没有独立制品的条目（打包类型为 pom 的都是 BOM 导入）
_POM_ONLY_TYPES = {"pom"}


def http_text(url: str, timeout: int = 60) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - 固定 https 公开源
        return response.read().decode("utf-8", "ignore")


def pypi_targets(limit: int) -> list[dict[str, Any]]:
    payload = json.loads(http_text(TOP_PYPI_URL))
    rows = payload.get("rows") or []
    targets: list[dict[str, Any]] = []
    for row in rows[:limit]:
        name = str(row.get("project", "")).strip()
        if not name or name.startswith("-"):
            continue
        targets.append(
            {
                "ecosystem": "pypi",
                "component": name,
                "version": "latest",
                "note": "PyPI 下载排行目标",
                "sourceNote": f"{TOP_PYPI_URL} 排名 #{row.get('rank')}（近一月下载 {row.get('download_count')}）",
            }
        )
    return targets


_DEP_BLOCK = re.compile(r"<dependency>(.*?)</dependency>", re.S)
_FIELD = {
    "groupId": re.compile(r"<groupId>(.*?)</groupId>", re.S),
    "artifactId": re.compile(r"<artifactId>(.*?)</artifactId>", re.S),
    "version": re.compile(r"<version>(.*?)</version>", re.S),
    "type": re.compile(r"<type>(.*?)</type>", re.S),
}


def maven_targets(version: str) -> list[dict[str, Any]]:
    pom = http_text(SPRING_BOM_URL.format(version=version))
    targets: list[dict[str, Any]] = []
    seen: set[str] = set()
    for block in _DEP_BLOCK.findall(pom):
        fields = {name: (pattern.search(block).group(1).strip() if pattern.search(block) else "") for name, pattern in _FIELD.items()}
        group, artifact, dep_version = fields["groupId"], fields["artifactId"], fields["version"]
        if not group or not artifact or not dep_version:
            continue
        if "${" in dep_version:  # 属性占位符：BOM 自己没定死版本，跳过（不猜）
            continue
        if fields["type"].lower() in _POM_ONLY_TYPES or artifact.endswith("-bom") or artifact.endswith("-dependencies"):
            continue
        coordinate = f"{group}:{artifact}"
        if coordinate in seen:
            continue
        seen.add(coordinate)
        targets.append(
            {
                "ecosystem": "maven",
                "component": coordinate,
                "version": dep_version,
                "note": "Spring Boot 托管依赖",
                "sourceNote": f"spring-boot-dependencies {version}（Maven Central BOM）",
            }
        )
    return targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="从真实排行/BOM 生成指纹采集目标清单")
    parser.add_argument("--out", required=True)
    parser.add_argument("--pypi-top", type=int, default=0, help="取 PyPI 下载排行前 N 个（0=不取）")
    parser.add_argument("--spring-bom", default="", help="取该版本 Spring Boot BOM 的全部托管依赖")
    parser.add_argument("--curated", default="scripts/binary-fingerprint-targets.json", help="合并进来的人工清单（npm 平台子包等）")
    args = parser.parse_args(argv)

    curated_path = Path(args.curated)
    curated: list[dict[str, Any]] = []
    if curated_path.exists():
        curated = json.loads(curated_path.read_text(encoding="utf-8")).get("targets", [])

    targets: list[dict[str, Any]] = []
    provenance: list[str] = []

    if args.pypi_top:
        pypi = pypi_targets(args.pypi_top)
        targets += pypi
        provenance.append(f"{TOP_PYPI_URL}（前 {args.pypi_top} 名，实际 {len(pypi)} 条）")
        print(f"PyPI 排行目标: {len(pypi)}")
    if args.spring_bom:
        maven = maven_targets(args.spring_bom)
        targets += maven
        provenance.append(f"{SPRING_BOM_URL.format(version=args.spring_bom)}（{len(maven)} 条托管依赖）")
        print(f"Maven BOM 目标: {len(maven)}")
    targets += curated
    if curated:
        provenance.append(f"人工清单 {curated_path}（{len(curated)} 条：npm 平台子包等）")

    # 去重（同一生态同一坐标只留一条；人工清单优先——它带的是"为什么采这个包"的判断）
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for item in curated + targets:
        key = (item["ecosystem"], item["component"])
        merged.setdefault(key, item)
    final = list(merged.values())

    payload = {
        "generatedAt": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "_note": "生产级指纹库的采集目标清单：由真实排行/BOM 生成，每个目标带 sourceNote 说明来源。",
        "_sources": provenance,
        "_counts": {ecosystem: sum(1 for item in final if item["ecosystem"] == ecosystem) for ecosystem in ("npm", "pypi", "maven")},
        "targets": final,
    }
    out = Path(args.out)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"合计 {len(final)} 个目标（{payload['_counts']}）→ {out}")
    print("提示：全量采集是批处理任务（数千个制品 = GB 级带宽 + 小时级时间），建议按生态分批跑：")
    print("  python scripts/collect_binary_fingerprints.py --targets <清单> --only maven --merge-into <库>")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
