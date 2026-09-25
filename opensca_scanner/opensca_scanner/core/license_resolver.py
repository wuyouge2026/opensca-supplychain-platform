"""许可证识别：为组件补齐 license 字段。

分层策略（依次尝试，取到即停）：
1. 本地证据：项目里包目录下的 LICENSE/COPYING 文件（离线可用、最可靠）；
2. 注册表元数据：npm registry / PyPI 的包元数据里带的 license（需要网络）；
3. 两者都拿不到就保持为空，页面显示「未声明」——不猜、不编。

为什么不做成全量 SPDX 扫描：那需要 scancode-toolkit（体积大、扫描慢），
而 SCA 场景真正要回答的是「这个组件是什么许可证」，注册表元数据已经够用；
本地 LICENSE 命中时优先用本地结果，因为它与本次扫描的实物一致。
"""

import io
import json
import logging
import os
import re
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# 每次扫描最多查询多少个组件（避免大项目把扫描卡在网络上）；
# 超出时会打日志说明，不做静默截断。
MAX_LOOKUPS = 60
HTTP_TIMEOUT_SECONDS = 5
# Maven jar 冗底读取的上限（超过就不下载：许可证探测不值得拖垮扇描）
MAX_JAR_BYTES = 25 * 1024 * 1024

# 常见许可证写法 → SPDX 标识（注册表里返回的是自由文本，需要归一）
SPDX_ALIASES = {
    "mit": "MIT",
    "mit license": "MIT",
    "the mit license": "MIT",
    "apache 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "bsd": "BSD-3-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "isc": "ISC",
    "mpl-2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "lgpl-3.0": "LGPL-3.0-only",
    "gpl-3.0": "GPL-3.0-only",
    "gplv3": "GPL-3.0-only",
    "gpl-2.0": "GPL-2.0-only",
    "gplv2": "GPL-2.0-only",
    "agpl-3.0": "AGPL-3.0-only",
    "unlicense": "Unlicense",
    "the unlicense": "Unlicense",
    "0bsd": "0BSD",
    "wtfpl": "WTFPL",
    "zlib": "Zlib",
    "python-2.0": "Python-2.0",
    "psf": "Python-2.0",
}

# LICENSE 文件里常见的关键词 → SPDX（按顺序匹配，命中即返回）
LICENSE_FILE_HINTS = [
    ("apache license", "Apache-2.0"),
    ("apache software license", "Apache-2.0"),
    ("mit license", "MIT"),
    ("permission is hereby granted, free of charge", "MIT"),
    ("bsd 3-clause", "BSD-3-Clause"),
    ("redistribution and use in source and binary forms", "BSD-3-Clause"),
    ("isc license", "ISC"),
    ("mozilla public license", "MPL-2.0"),
    ("gnu affero general public license", "AGPL-3.0-only"),
    ("gnu lesser general public license", "LGPL-3.0-only"),
    ("gnu general public license", "GPL-3.0-only"),
    ("the unlicense", "Unlicense"),
    ("zlib license", "Zlib"),
]

_CACHE: dict[str, tuple[str, str]] = {}


def _base_url(env_name: str, default: str) -> str:
    """取数据源基地址（内网可指向 Nexus/Artifactory 等镜像）。

    Args:
        env_name: 环境变量名
        default: 默认（外网）地址

    Returns:
        去掉尾部斜杠的基地址
    """
    return (os.environ.get(env_name) or default).rstrip("/")


_SNAPSHOT_CACHE: dict[str, tuple[str, str]] | None = None
# 缓存键 (快照路径, mtime)：libpack 原子切换或直接替换文件后 mtime 变化即失效，
# 不必重启扫描进程（文档声称“下一次扫描即生效”，此前对快照并不成立）
_SNAPSHOT_CACHE_KEY: tuple[str, float] | None = None


def _snapshot_cache_key() -> tuple[str, float]:
    """快照的缓存键：路径 + mtime。

    读不到文件时返回 ``(path, 0.0)`` —— 仍缓存空表，但键里带着路径，
    等文件到位后下一次调用就会重新加载。
    """
    from opensca_scanner.core.runtime_mode import license_snapshot_path

    path = license_snapshot_path()
    if not path:
        return "", 0.0
    try:
        return path, Path(path).stat().st_mtime
    except OSError:
        return path, 0.0


def load_license_snapshot(path: str = "") -> dict[str, tuple[str, str]]:
    """加载离线许可证快照（断网时的许可证数据源）。

    快照支持两种写法，便于收集端自由生成：
      {"npm|lodash@4.17.20": "MIT", "PyPI|flask@0.12.2": "BSD-3-Clause"}
      [{"ecosystem": "npm", "name": "lodash", "version": "4.17.20", "license": "MIT"}]

    Args:
        path: 快照路径；为空时取 ``OPENSCA_LICENSE_SNAPSHOT`` / libpack 内的快照

    Returns:
        key -> (license_name, spdx) 映射；文件缺失或损坏时返回空表（不阻断扇描）
    """
    if not path:
        from opensca_scanner.core.runtime_mode import license_snapshot_path

        path = license_snapshot_path()
    if not path or not Path(path).is_file():
        return {}
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError) as exc:
        logger.warning("许可证快照读取失败（继续执行）: %s", exc)
        return {}

    table: dict[str, tuple[str, str]] = {}
    if isinstance(payload, dict):
        for key, value in payload.items():
            spdx = normalize_spdx(value if isinstance(value, str) else str(value))
            if not spdx:
                continue
            key_text = str(key)
            table[key_text] = (spdx, spdx)
            # 生态大小写归一后再存一份：收集端手写快照时生态写法往往不统一（npm/NPM/PyPI）
            if "|" in key_text:
                eco, rest = key_text.split("|", 1)
                table[f"{eco.strip().lower()}|{rest.strip()}"] = (spdx, spdx)
    elif isinstance(payload, list):
        for item in payload:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            version = str(item.get("version") or "").strip()
            eco = str(item.get("ecosystem") or "").strip().lower()
            spdx = normalize_spdx(item.get("license") or item.get("spdx"))
            if name and spdx:
                table[f"{eco}|{name}@{version}"] = (spdx, spdx)
                table[f"{name}@{version}"] = (spdx, spdx)
    logger.info("许可证快照已加载：%d 条", len(table))
    return table


def lookup_snapshot_license(name: str, version: str, ecosystem: str) -> tuple[str, str]:
    """从离线快照取许可证（不联网）。

    Args:
        name: 包名
        version: 版本
        ecosystem: 生态

    Returns:
        (license_name, spdx)；未命中返回两个空串
    """
    global _SNAPSHOT_CACHE, _SNAPSHOT_CACHE_KEY
    key = _snapshot_cache_key()
    if _SNAPSHOT_CACHE is None or key != _SNAPSHOT_CACHE_KEY:
        _SNAPSHOT_CACHE = load_license_snapshot()
        _SNAPSHOT_CACHE_KEY = key
    if not _SNAPSHOT_CACHE:
        return "", ""
    eco = _ECOSYSTEM_ALIASES.get((ecosystem or "").strip().lower(), (ecosystem or "").strip().lower())
    for key in (f"{eco}|{name}@{version}", f"{eco}:{name}@{version}", f"{name}@{version}"):
        if key in _SNAPSHOT_CACHE:
            return _SNAPSHOT_CACHE[key]
    return "", ""
_ECOSYSTEM_ALIASES = {
    "npm": "npm",
    "node": "npm",
    "javascript": "npm",
    "pip": "pypi",
    "pypi": "pypi",
    "python": "pypi",
    "python-pkg": "pypi",
    "maven": "maven",
    "java": "maven",
}


def normalize_spdx(raw: str | None) -> str:
    """把注册表/文件里的自由文本许可证归一成 SPDX 标识。

    Args:
        raw: 原始许可证文本（可能很长，例如 PyPI 的 license 字段）

    Returns:
        SPDX 标识；无法识别时返回空字符串（宁可为空也不猜）
    """
    if not raw:
        return ""
    text = " ".join(str(raw).split()).strip().lower()
    if not text:
        return ""
    if text in SPDX_ALIASES:
        return SPDX_ALIASES[text]
    # PyPI classifier 常见形态：License :: OSI Approved :: MIT License
    if "::" in text:
        tail = text.rsplit("::", 1)[-1].strip()
        if tail in SPDX_ALIASES:
            return SPDX_ALIASES[tail]
        for alias, spdx in SPDX_ALIASES.items():
            if tail == alias or tail.startswith(alias + " "):
                return spdx
    for alias, spdx in SPDX_ALIASES.items():
        if text.startswith(alias):
            return spdx
    return ""


def detect_from_license_file(path: Path) -> str:
    """从 LICENSE/COPYING 文件内容识别许可证。

    Args:
        path: 许可证文件路径

    Returns:
        SPDX 标识；识别不出返回空字符串
    """
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")[:4000].lower()
    except OSError:
        return ""
    for hint, spdx in LICENSE_FILE_HINTS:
        if hint in text:
            return spdx
    return ""


def find_local_license(project_path: str | Path, component_name: str) -> str:
    """在项目里定位组件自带的 LICENSE 文件。

    只认「组件自己的目录」，不用项目根目录的 LICENSE 冒充依赖的许可证。

    Args:
        project_path: 解压后的项目目录
        component_name: 组件名（可能是 maven 的 groupId:artifactId）

    Returns:
        SPDX 标识；没找到返回空字符串
    """
    root = Path(project_path)
    if not root.is_dir():
        return ""
    leaf = component_name.split(":")[-1]
    candidates: list[Path] = []
    for base in (root / "node_modules" / component_name, root / "node_modules" / leaf):
        candidates.extend([base / "LICENSE", base / "LICENSE.md", base / "LICENSE.txt", base / "COPYING"])
    for candidate in candidates:
        if candidate.is_file():
            spdx = detect_from_license_file(candidate)
            if spdx:
                return spdx
    return ""


def _http_text(url: str) -> str:
    """抓取纯文本响应（POM 等）；失败返回空串，不打断扇描。"""
    request = urllib.request.Request(url, headers={"User-Agent": "opensca-scanner/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            return response.read().decode("utf-8", errors="ignore")
    except (OSError, ValueError) as exc:
        logger.debug("许可证数据源不可达 %s: %s", url, exc)
        return ""


def _http_json(url: str) -> dict[str, Any] | None:
    request = urllib.request.Request(url, headers={"User-Agent": "opensca-scanner/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            return json.loads(response.read().decode("utf-8", errors="ignore"))
    # URLError / HTTPError / socket 超时都是 OSError 的子孙，这里统一兜住：
    # 注册表不可达只会让许可证留空，绝不能打断扫描。
    except (OSError, ValueError) as exc:
        logger.debug("注册表查询失败 %s: %s", url, exc)
        return None


def _license_from_jar(name: str, version: str) -> str:
    """兜底：从 Maven 制品 jar 里的 META-INF/LICENSE* 读许可证。

    为什么需要这一层：部分制品（例如 ASF 系 log4j）的 POM 根本没声明 licenses，
    但 jar 里带着 LICENSE 全文。下载整个 jar 成本更高，所以只在 POM 链均无结果时才试，
    且对体积设上限（超限直接放弃，不做无意义的下载）。

    Args:
        name: groupId:artifactId
        version: 版本

    Returns:
        SPDX 标识；读不到返回空字符串
    """
    if ":" not in name or not version:
        return ""
    group, artifact = name.split(":", 1)
    path = group.replace(".", "/")
    url = f"{_base_url('OPENSCA_MAVEN_MIRROR', 'https://repo1.maven.org')}/maven2/{path}/{artifact}/{version}/{artifact}-{version}.jar"
    data = _http_bytes(url, max_bytes=MAX_JAR_BYTES)
    if not data:
        return ""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for entry in archive.namelist():
                upper = entry.upper()
                if upper.startswith("META-INF/") and (
                    upper.endswith("/LICENSE") or upper.endswith("/LICENSE.TXT")
                    or upper.endswith("/COPYING") or upper.endswith("/LICENSE.MD")
                ):
                    with archive.open(entry) as stream:
                        text = stream.read(4096).decode("utf-8", errors="ignore").lower()
                    for hint, spdx in LICENSE_FILE_HINTS:
                        if hint in text:
                            return spdx
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        logger.debug("读取 jar 内许可证失败 %s: %s", url, exc)
    return ""


def _http_bytes(url: str, max_bytes: int) -> bytes | None:
    """下载二进制并限制体积；超限或失败返回 None。"""
    request = urllib.request.Request(url, headers={"User-Agent": "opensca-scanner/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            declared = response.headers.get("Content-Length")
            if declared and int(declared) > max_bytes:
                logger.debug("跳过过大的制品 %s (%s bytes)", url, declared)
                return None
            data = response.read(max_bytes + 1)
            if len(data) > max_bytes:
                logger.debug("制品超过上限，已丢弃 %s", url)
                return None
            return data
    except (OSError, ValueError) as exc:
        logger.debug("制品下载失败 %s: %s", url, exc)
        return None


def _spdx_from_pom(text: str) -> str:
    """从 POM 文本里取声明的许可证。"""
    block = re.search(r"<licenses>(.*?)</licenses>", text, re.S)
    if not block:
        return ""
    for raw in re.findall(r"<name>(.*?)</name>", block.group(1), re.S):
        spdx = normalize_spdx(raw)
        if spdx:
            return spdx
    return ""


def _parent_pom_url(text: str) -> str:
    """从 POM 里取出其父 POM 的下载地址（取不到返回空）。"""
    parent = re.search(r"<parent>(.*?)</parent>", text, re.S)
    if not parent:
        return ""
    body = parent.group(1)
    group = re.search(r"<groupId>(.*?)</groupId>", body, re.S)
    artifact = re.search(r"<artifactId>(.*?)</artifactId>", body, re.S)
    version = re.search(r"<version>(.*?)</version>", body, re.S)
    if not (group and artifact and version):
        return ""
    g, a, v = group.group(1).strip(), artifact.group(1).strip(), version.group(1).strip()
    return f"https://repo1.maven.org/maven2/{g.replace('.', '/')}/{a}/{v}/{a}-{v}.pom"


def lookup_maven_license(name: str, version: str) -> tuple[str, str]:
    """从 Maven Central 的 POM 里读许可证。

    Maven 没有类似 npm/PyPI 的元数据接口，许可证写在 POM 的 <licenses> 节点里，
    直接拉 POM 解析是最可靠且成本最低的做法。

    Args:
        name: groupId:artifactId
        version: 版本

    Returns:
        (license_name, license_spdx_id)；查不到返回两个空串
    """
    if ":" not in name or not version:
        return "", ""
    group, artifact = name.split(":", 1)
    path = group.replace(".", "/")
    url = f"{_base_url('OPENSCA_MAVEN_MIRROR', 'https://repo1.maven.org')}/maven2/{path}/{artifact}/{version}/{artifact}-{version}.pom"
    cache_key = f"maven:{name}@{version}"
    if cache_key in _CACHE:
        return _CACHE[cache_key]

    result: tuple[str, str] = ("", "")
    text = _http_text(url)
    if text:
        spdx = _spdx_from_pom(text)
        if not spdx:
            # ASF 系 POM 常把 licenses 声明在父 POM 里，向上回溯一级（有界，不递归）
            parent_url = _parent_pom_url(text)
            if parent_url:
                parent_text = _http_text(parent_url)
                if parent_text:
                    spdx = _spdx_from_pom(parent_text)
        if spdx:
            result = (spdx, spdx)
        if not spdx:
            # POM 链没声明时，退回读 jar 里的 META-INF/LICENSE（仍是事实来源，不猜）
            spdx = _license_from_jar(name, version)
        if spdx:
            result = (spdx, spdx)
    _CACHE[cache_key] = result
    return result


def lookup_registry_license(name: str, version: str, ecosystem: str) -> tuple[str, str]:
    """向包注册表查询许可证。

    Args:
        name: 包名
        version: 版本
        ecosystem: 生态（npm/pypi/...）

    Returns:
        (license_name, license_spdx_id)；查不到返回两个空串
    """
    eco = _ECOSYSTEM_ALIASES.get((ecosystem or "").strip().lower(), "")
    if not eco or not name:
        return "", ""
    cache_key = f"{eco}:{name}@{version}"
    if cache_key in _CACHE:
        return _CACHE[cache_key]

    result = ("", "")
    if eco == "npm":
        encoded = name.replace("/", "%2F")
        data = _http_json(f"{_base_url('OPENSCA_NPM_REGISTRY', 'https://registry.npmjs.org')}/{encoded}/{version or 'latest'}")
        if data:
            raw = data.get("license") or data.get("licenses")
            if isinstance(raw, list):  # 旧格式：[{"type": "MIT"}]
                raw = raw[0].get("type") if raw and isinstance(raw[0], dict) else ""
            spdx = normalize_spdx(raw if isinstance(raw, str) else "")
            if spdx:
                result = (spdx, spdx)
    elif eco == "maven":
        result = lookup_maven_license(name, version)
    elif eco == "pypi":
        data = _http_json(f"{_base_url('OPENSCA_PYPI_MIRROR', 'https://pypi.org')}/pypi/{name}/{version or 'json'}/json")
        if data:
            info = data.get("info") or {}
            spdx = normalize_spdx(info.get("license"))
            if not spdx:
                for classifier in info.get("classifiers") or []:
                    spdx = normalize_spdx(classifier)
                    if spdx:
                        break
            if spdx:
                result = (spdx, spdx)

    _CACHE[cache_key] = result
    return result


# 注册表通道的三个镜像基址环境变量：配了任一个即认为「内网可达」，离线也允许查
_REGISTRY_ENV_VARS = ("OPENSCA_NPM_REGISTRY", "OPENSCA_PYPI_MIRROR", "OPENSCA_MAVEN_MIRROR")


def _registry_lookup_allowed() -> bool:
    """离线模式下是否仍允许查包注册表。

    为什么要有这个判断：断网现场若既没有许可证快照、组件本地也没有 LICENSE 文件，
    注册表通道必然失败——但每一条都会等满 5s 超时（``_http_*`` 的 timeout），按
    ``MAX_LOOKUPS`` 上限最坏 ≈300s 纯白等，且结果必然为空。显式跳过并计数比
    "卡五分钟然后啥也没查到"有用得多。

    配了内网镜像（Nexus/Artifactory）说明内网可达，此时不算白等，仍允许查。

    Returns:
        允许查注册表返回 True；离线且未配内网镜像返回 False
    """
    from opensca_scanner.core.runtime_mode import is_offline

    if not is_offline():
        return True
    return any((os.environ.get(name) or "").strip() for name in _REGISTRY_ENV_VARS)


def resolve_license_fields(
    components: list[Any],
    project_path: str | Path,
    max_lookups: int = MAX_LOOKUPS,
    stats: dict[str, int] | None = None,
) -> int:
    """为缺少许可证的**普通组件**补齐 license_name / license_spdx_id。

    与 :func:`resolve_component_licenses` 的差别只有入参形态（这里吃 ``Component``
    列表，不需要 EnhancedComponent），因此**可以在规则之前调用**。

    为什么需要能在规则之前调用：许可证规则读的就是这两个字段；若补全只发生在
    ``Pipeline.run`` 之后，规则永远看不到快照/本地文件/注册表的结果——
    于是"把许可证快照放进 libpack"也不会多出一条产出。

    已有许可证的组件不动（尊重扫描侧或人工填写的值），故可重复调用。

    Args:
        components: 普通组件清单
        project_path: 解压后的项目目录（用于本地 LICENSE 证据）
        max_lookups: 单次扫描最多做多少次注册表查询
        stats: 可选出参；回填 resolved / skipped_due_to_cap / skipped_offline，
            供调用方把"降级"显式上报（否则现场只会看到"许可证全是未声明"）

    Returns:
        实际补齐的组件数
    """
    pending = [c for c in components if not (c.license_spdx_id or c.license_name)]
    if not pending:
        if stats is not None:
            stats.update({"resolved": 0, "skipped_due_to_cap": 0, "skipped_offline": 0})
        return 0

    registry_allowed = _registry_lookup_allowed()
    lookups = 0
    resolved = 0
    skipped_due_to_cap = 0
    skipped_offline = 0
    for component in pending:
        # 取数优先级：离线快照（断网也能用）→ 本地 LICENSE 文件 → 在线注册表
        spdx = ""
        source = ""
        _, snapshot_spdx = lookup_snapshot_license(component.name, component.version, component.language)
        if snapshot_spdx:
            spdx, source = snapshot_spdx, "libpack-snapshot"
        if not spdx:
            spdx = find_local_license(project_path, component.name)
            source = "local-license-file"
        if not spdx:
            if not registry_allowed:
                skipped_offline += 1
                continue
            if lookups < max_lookups:
                lookups += 1
                _, spdx = lookup_registry_license(component.name, component.version, component.language)
                source = "registry"
            else:
                skipped_due_to_cap += 1
                continue
        if spdx:
            component.license_spdx_id = spdx
            component.license_name = component.license_name or spdx
            component.raw_metadata = {**(component.raw_metadata or {}), "license_source": source}
            resolved += 1

    if skipped_due_to_cap:
        # 不做静默截断：明确告诉运维有多少组件因限额没查
        logger.warning(
            "许可证查询上限 %d 已达，%d 个组件未查询（可调大 max_lookups）",
            max_lookups, skipped_due_to_cap,
        )
    if skipped_offline:
        # 同样不静默：离线跳过必须可被运维看见，否则表现为"扫了但许可证全是未声明"
        logger.warning(
            "离线模式且未配置内网镜像，跳过包注册表查询：%d 个组件"
            "（可提供 license-snapshot.json，或配 OPENSCA_NPM_REGISTRY/OPENSCA_PYPI_MIRROR/OPENSCA_MAVEN_MIRROR）",
            skipped_offline,
        )
    if stats is not None:
        stats.update(
            {
                "resolved": resolved,
                "skipped_due_to_cap": skipped_due_to_cap,
                "skipped_offline": skipped_offline,
            }
        )
    return resolved


def resolve_component_licenses(
    enhanced_components: list[Any],
    project_path: str | Path,
    max_lookups: int = MAX_LOOKUPS,
) -> int:
    """为缺少许可证的组件补齐 license_name / license_spdx_id。

    已有许可证的组件不动（尊重扫描侧或人工填写的值）。

    Args:
        enhanced_components: 组件清单（含 findings 的增强组件）
        project_path: 解压后的项目目录（用于本地 LICENSE 证据）
        max_lookups: 单次扫描最多做多少次注册表查询

    Returns:
        实际补齐的组件数
    """
    return resolve_license_fields(
        [ec.component for ec in enhanced_components], project_path, max_lookups
    )
