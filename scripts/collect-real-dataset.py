#!/usr/bin/env python
"""采集**真实**恶意包情报与**真实**正常包，产出可训练的恶意包数据集。

数据来源（全部公开、无需鉴权）：
  恶意：OSV 公共桶 `osv-vulnerabilities.storage.googleapis.com/{npm,PyPI}/all.zip` 里的 `MAL-*`
        条目（上游即 OSSF malicious-packages，当前最权威的开放恶意包情报）。
  正常：① 平台自己扫过的真实组件（`--platform-findings`）；
        ② 知名/在用包清单；③ 可选 `--benign-from-registry`：npm 搜索接口 + top-pypi 榜单。
        描述一律来自**包注册表真实元数据**（registry.npmjs.org / pypi.org）。

为什么只用「推断时可见的字段」：推理时模型看到的是
`Package: <名字> + Description: <注册表描述>`，而恶意包往往**已被下架**（拿不到描述）。
因此本采集器**不使用 OSV 通告正文当描述**（那是事后情报，推理时不存在）：
注册表有描述就填、没有就留空——空描述本身就是真实推理分布的一部分。

产出（schema 与平台数据集一致）：
  {"samples": [{"name","version","label","description","ecosystem"}...], "meta": {...溯源...}}
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path

OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
USER_AGENT = "opensca-scanner-dataset-collector/1.0 (+offline supply chain assessment)"
ECOSYSTEMS = ("npm", "PyPI")

#: 广为使用、肯定属于“正常”的包（跨生态取样，避免只学 npm）
KNOWN_BENIGN = {
    "npm": [
        "lodash", "axios", "react", "react-dom", "express", "vue", "next", "typescript", "webpack",
        "eslint", "prettier", "jest", "vite", "rollup", "chalk", "commander", "debug", "semver",
        "moment", "dayjs", "uuid", "zod", "rxjs", "redux", "immer", "dotenv", "cors", "helmet",
        "mongoose", "sequelize", "knex", "pg", "mysql2", "redis", "ioredis", "socket.io", "ws",
        "fastify", "koa", "nestjs", "tailwindcss", "postcss", "autoprefixer", "sass", "less",
        "three", "d3", "echarts", "chart.js", "formik", "yup", "ajv", "nanoid", "date-fns",
        "bcrypt", "jsonwebtoken", "passport", "nodemailer", "multer", "sharp", "cheerio",
        "jsdom", "puppeteer", "playwright", "cypress", "vitest", "mocha", "chai", "sinon",
    ],
    "PyPI": [
        "requests", "numpy", "pandas", "flask", "django", "fastapi", "sqlalchemy", "pydantic",
        "click", "rich", "httpx", "aiohttp", "scipy", "scikit-learn", "matplotlib", "pillow",
        "beautifulsoup4", "lxml", "pyyaml", "jinja2", "celery", "redis", "psycopg2-binary",
        "pytest", "black", "ruff", "mypy", "boto3", "urllib3", "cryptography", "paramiko",
        "openpyxl", "docxtpl", "python-dateutil", "tqdm", "loguru", "uvicorn", "gunicorn",
        "minio", "transformers", "torch", "tensorflow", "openai", "langchain",
    ],
}


def log(message: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {message}", flush=True)


def parse_json(payload: bytes | None):
    """安全解析 JSON：失败留日志并返回 None（不静默吞异常）。"""
    if not payload:
        return None
    try:
        return json.loads(payload.decode("utf-8", "replace"))
    except (ValueError, TypeError, UnicodeDecodeError) as exc:
        log(f"  JSON 解析失败: {type(exc).__name__}: {exc}")
        return None


def fetch(url: str, timeout: int = 60, retries: int = 2) -> bytes | None:
    """带重试的 GET；404 视为“不存在”返回 None（恶意包被下架是常态）。"""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            if attempt == retries:
                log(f"  抓取失败 HTTP {error.code}: {url}")
                return None
            time.sleep(1.5 * (attempt + 1))
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            if attempt == retries:
                log(f"  抓取异常 {type(exc).__name__}: {url}")
                return None
            time.sleep(1.5 * (attempt + 1))
    return None


def download_osv_zip(ecosystem: str, cache_dir: Path) -> Path | None:
    """下载某生态的 OSV 全量包（带本地缓存，便于重跑）。"""
    target = cache_dir / f"{ecosystem}-all.zip"
    if target.is_file() and target.stat().st_size > 1024:
        log(f"{ecosystem}: 使用缓存 {target.name}（{target.stat().st_size / 1048576:.1f}MB）")
        return target
    url = f"{OSV_BUCKET}/{ecosystem}/all.zip"
    log(f"{ecosystem}: 下载 {url}")
    payload = fetch(url, timeout=900, retries=1)
    if not payload:
        return None
    target.write_bytes(payload)
    log(f"{ecosystem}: 已下载 {target.stat().st_size / 1048576:.1f}MB")
    return target


def collect_malicious(zip_path: Path, ecosystem: str, limit: int) -> list[dict]:
    """从 OSV 全量包里筛出 `MAL-*`（恶意包）条目，抽出包名与受影响版本。"""
    expected = "npm" if ecosystem.lower() == "npm" else "pypi"
    label = "npm" if expected == "npm" else "PyPI"
    found: dict[str, dict] = {}
    with zipfile.ZipFile(zip_path) as archive:
        names = [n for n in archive.namelist() if re.search(r"(^|/)MAL-\d{4}-\d+\.json$", n)]
        log(f"{ecosystem}: 全量包内 MAL-* 条目 {len(names)} 条")
        for name in names:
            if len(found) >= limit:
                break
            entry = parse_json(archive.read(name))
            if not isinstance(entry, dict):
                continue
            for affected in entry.get("affected") or []:
                package = affected.get("package") or {}
                ecosystem_name = str(package.get("ecosystem") or "").lower()
                package_name = str(package.get("name") or "").strip()
                if not package_name or (ecosystem_name and ecosystem_name != expected):
                    continue
                versions = [str(v) for v in (affected.get("versions") or [])][:5]
                found.setdefault(package_name, {
                    "name": package_name,
                    "version": versions[-1] if versions else "",
                    "label": 1,
                    "ecosystem": label,
                    "osv_id": entry.get("id", ""),
                })
    log(f"{ecosystem}: 去重后恶意包 {len(found)} 个")
    return list(found.values())


def _fetch_description(name: str, ecosystem: str) -> str | None:
    if ecosystem == "npm":
        # 用 /latest 而不是整包元数据：后者会把**所有历史版本**的清单一起下载
        # （lodash 单包 247KB、热门的包到 MB 级，1000 个就是几百 MB——实测把采集拖到十几分钟）。
        # 只要名字/描述/生态，/latest 足够且只有几 KB。
        payload = fetch(
            "https://registry.npmjs.org/" + urllib.parse.quote(name, safe="") + "/latest",
            timeout=30, retries=0,
        )
        data = parse_json(payload)
        description = (data or {}).get("description") if isinstance(data, dict) else None
        return str(description).strip() if isinstance(description, str) and description.strip() else None

    payload = fetch("https://pypi.org/pypi/" + urllib.parse.quote(name, safe="") + "/json", timeout=30, retries=0)
    data = parse_json(payload)
    summary = ((data or {}).get("info") or {}).get("summary") if isinstance(data, dict) else None
    return str(summary).strip() if isinstance(summary, str) and summary.strip() else None


def registry_description(
    name: str, ecosystem: str, cache: dict[str, str | None], cache_path: Path | None = None
) -> str | None:
    """取注册表里的真实描述（带本地缓存，便于反复迭代）；包已下架/不存在返回 None。"""
    key = f"{ecosystem}:{name.lower()}"
    if key in cache:
        return cache[key]
    result = _fetch_description(name, ecosystem)
    cache[key] = result
    if cache_path is not None:
        try:
            cache_path.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
        except OSError as exc:
            log(f"  描述缓存写入失败（不影响采集）: {type(exc).__name__}")
    return result


def fill_descriptions(
    samples: list[dict], cache: dict[str, str | None], cache_path: Path, workers: int = 8
) -> None:
    """并发补上注册表真实描述（就地修改，带缓存）。"""
    def one(sample: dict) -> None:
        description = registry_description(sample["name"], sample["ecosystem"], cache, cache_path)
        sample["description"] = description or ""
        sample["registry_found"] = description is not None

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(one, samples))


def is_plausible_package_name(name: str) -> bool:
    """过滤明显不是包名的噪声。

    为什么需要：npm 搜索接口会混入路径/文件名（现场就撞到过 `src\\index.js`，
    抓取直接 405）。这类名字既不是真包，也会把“正常包”的先验带脏。
    """
    if not name or len(name) > 214 or name.startswith(".") or name.endswith("."):
        return False
    if "\\" in name or "/" in name.replace("@", "", 1) and not name.startswith("@"):
        return False
    return not (" " in name or name.endswith(".js"))


def discover_npm_popular(limit: int) -> list[str]:
    """从 npm 搜索接口按几个常用关键词发现**真实存在**的包名。

    为什么不用“自己编一份热门榜”：真实正常包的定义就是“真在注册表里、真有人用”。
    """
    keywords = ["utils", "cli", "http", "react", "vue", "test", "build", "database", "config", "logger"]
    names: list[str] = []
    for keyword in keywords:
        if len(names) >= limit:
            break
        payload = fetch(f"https://registry.npmjs.org/-/v1/search?text={keyword}&size=250", timeout=60, retries=1)
        data = parse_json(payload)
        objects = (data or {}).get("objects") if isinstance(data, dict) else None
        for item in objects or []:
            name = str((item.get("package") or {}).get("name") or "").strip()
            if name and not name.startswith("@types/"):
                names.append(name)
    return list(dict.fromkeys(names))[:limit]


def discover_pypi_top(limit: int) -> list[str]:
    """从公开的 top-pypi-packages 榜单取真实在用的 PyPI 包名。"""
    payload = fetch(
        "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json",
        timeout=90, retries=1,
    )
    data = parse_json(payload)
    rows = (data or {}).get("rows") if isinstance(data, dict) else None
    names = [str((row or {}).get("project") or "").strip() for row in rows or []]
    return [name for name in dict.fromkeys(names) if name][:limit]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True, help="输出数据集 JSON")
    parser.add_argument("--cache-dir", default="./.cache/real-dataset", help="下载缓存目录")
    parser.add_argument("--malicious-per-ecosystem", type=int, default=500)
    parser.add_argument("--benign-per-ecosystem", type=int, default=500)
    parser.add_argument("--platform-findings", default="", help="可选：平台导出组件 JSON（真实在用包）")
    parser.add_argument("--benign-from-registry", action="store_true",
                        help="额外从 npm 搜索接口与 top-pypi 榜单发现真实正常包（联网）")
    args = parser.parse_args(argv)

    cache_dir = Path(args.cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    # 描述缓存：反复迭代时不必重复打注册表（也减轻对方服务压力）
    cache_path = cache_dir / "descriptions.json"
    description_cache: dict[str, str | None] = {}
    if cache_path.is_file():
        loaded = parse_json(cache_path.read_bytes())
        description_cache = loaded if isinstance(loaded, dict) else {}

    malicious: list[dict] = []
    for ecosystem in ECOSYSTEMS:
        zip_path = download_osv_zip(ecosystem, cache_dir)
        if zip_path:
            malicious.extend(collect_malicious(zip_path, ecosystem, args.malicious_per_ecosystem))

    log(f"恶意样本合计 {len(malicious)}；开始补注册表描述（能取到多少就填多少）")
    fill_descriptions(malicious, description_cache, cache_path)
    with_desc = sum(1 for s in malicious if s["description"])
    log(f"恶意样本描述覆盖率 {with_desc}/{len(malicious)}（下架包取不到描述属正常，空描述同样是真实信号）")

    benign: list[dict] = []
    for ecosystem, names in KNOWN_BENIGN.items():
        for name in names[: args.benign_per_ecosystem]:
            benign.append({"name": name, "version": "", "label": 0, "ecosystem": ecosystem})
    if args.platform_findings and Path(args.platform_findings).is_file():
        extra = parse_json(Path(args.platform_findings).read_bytes())
        for item in extra if isinstance(extra, list) else []:
            benign.append({
                "name": item["name"], "version": item.get("version", ""),
                "label": 0, "ecosystem": item.get("ecosystem", "npm"),
            })
    if args.benign_from_registry:
        log("发现真实正常包：npm 搜索接口 + top-pypi 榜单")
        for name in discover_npm_popular(args.benign_per_ecosystem):
            benign.append({"name": name, "version": "", "label": 0, "ecosystem": "npm"})
        for name in discover_pypi_top(args.benign_per_ecosystem):
            benign.append({"name": name, "version": "", "label": 0, "ecosystem": "PyPI"})
    fill_descriptions(benign, description_cache, cache_path)

    def dedup(rows: list[dict]) -> list[dict]:
        seen: dict[tuple, dict] = {}
        for row in rows:
            seen.setdefault((row["ecosystem"].lower(), row["name"].lower()), row)
        return list(seen.values())

    malicious, benign = dedup(malicious), dedup(benign)
    # 同名包以 OSV 情报为准（恶意侧优先），避免同一坐标同时出现在两类里
    malicious_keys = {(s["ecosystem"].lower(), s["name"].lower()) for s in malicious}
    benign = [s for s in benign if (s["ecosystem"].lower(), s["name"].lower()) not in malicious_keys]

    malicious = [s for s in malicious if is_plausible_package_name(s["name"])]
    benign = [s for s in benign if is_plausible_package_name(s["name"])]
    samples = malicious + benign
    meta = {
        "collected_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "malicious_sources": [
            f"{OSV_BUCKET}/npm/all.zip (MAL-* 条目)", f"{OSV_BUCKET}/PyPI/all.zip (MAL-* 条目)",
        ],
        "benign_sources": [
            "知名/在用包清单", "平台真实扫到的组件（可选）",
            "包注册表真实元数据 (registry.npmjs.org, pypi.org)",
        ],
        "counts": {
            "malicious": len(malicious), "benign": len(benign),
            "malicious_with_description": sum(1 for s in malicious if s["description"]),
            "benign_with_description": sum(1 for s in benign if s["description"]),
        },
        "ecosystems": dict(Counter(s["ecosystem"] for s in samples)),
        "note": (
            "恶意样本取自 OSV 的 MAL-* 条目（上游 OSSF malicious-packages）；描述一律取包注册表真实字段，"
            "取不到就留空——不使用通告正文，因为推理时拿不到它。正常样本为真实在用包。"
            "训练/测试按样本切分（同一包不会出现在两类），避免同源泄漏。"
        ),
    }
    out_path.write_text(json.dumps({"samples": samples, "meta": meta}, ensure_ascii=False, indent=1), encoding="utf-8")
    log(f"数据集已写出：{out_path}（恶意 {len(malicious)} / 正常 {len(benign)}，共 {len(samples)} 条）")
    log(f"生态分布：{meta['ecosystems']}")
    log(f"描述覆盖率：恶意 {meta['counts']['malicious_with_description']}、正常 {meta['counts']['benign_with_description']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
