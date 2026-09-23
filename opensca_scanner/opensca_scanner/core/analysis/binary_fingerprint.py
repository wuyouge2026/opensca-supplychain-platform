"""二进制成分归属（P1 ③ L1：文件级哈希指纹）。

回答一个问题：**这个 .so / .node / .class 属于哪个组件、哪个版本？**

数据来自 `rules/binary-fingerprints*.json`（契约见 `.project/specs/binary-fingerprint-contract.md`），
生产级全量库由 libpack 的 `platform/binary-fingerprints/` 分发；仓库内的是种子样本。

## 三条口径不变量（本模块的存在理由）

1. **分母只算"可指纹匹配"的文件**：二进制/字节码（含内容魔数为 ELF/PE/Mach-O 的无后缀可执行文件）。
   文本文件不在 L1 口径内，单独计 `not_evaluated`——**既不算命中，也不算未识别**，
   否则"这个 jar 里大部分是 .class 之外的资源文件"会把未识别比例算虚高。
2. **命中分两档，强度不同**：`hash`（契约里的 sha256 精确命中，可用于定版本）、
   `filename`（同名且**唯一**才算，只能说明"像"）。同名多候选记为 `ambiguous`，不计命中——
   把"猜"混进命中率是这类功能最常见的失真来源。
3. **"没有可查的" ≠ "查了没查到"**：制品内一个可指纹文件都没有时，
   `no_fingerprint_available=True` 且 `unrecognized_ratio=None`（**不是 0.0**）。
   这是实测发现：npm 主包普遍不带二进制（预编译产物由安装脚本另下或放在 `*-linux-x64-*`
   可选平台子包里），把它们算成"未识别"会让比例被系统性高估。详情见
   `artifacts/binary-fingerprints/collect-report.md` 的「覆盖边界」。
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

#: 允许进指纹库的扩展名：二进制与字节码（与采集侧同一份清单，避免两边口径漂移）
FINGERPRINT_EXTENSIONS = {
    ".so", ".dll", ".dylib", ".node", ".class", ".jar",
    ".a", ".lib", ".dll.a", ".exe", ".o", ".ko",
}

#: 原生库（比字节码稀有很多，是二进制归属最硬的证据）
NATIVE_EXTENSIONS = {".so", ".dll", ".dylib", ".node", ".a", ".lib", ".dll.a", ".exe", ".o", ".ko"}

#: 无扩展名可执行文件的魔数（esbuild 的 `bin/esbuild`、biome、ffmpeg 都没有后缀）
BINARY_MAGICS = (
    b"\x7fELF",          # ELF
    b"MZ",               # PE / DOS
    b"\xca\xfe\xba\xbe",  # Mach-O fat（大端）
    b"\xbe\xba\xfe\xca",  # Mach-O fat（小端）
    b"\xcf\xfa\xed\xfe",  # Mach-O 64 位（小端）
    b"\xfe\xed\xfa\xcf",  # Mach-O 64 位（大端）
)

def _has_so_version_suffix(name: str) -> bool:
    """识别 `libz.so.1.2.11` 这类带版本号的 .so（只按扩展名会漏掉一大半真实系统库）。"""
    if ".so." not in name:
        return False
    base, _, tail = name.partition(".so.")
    parts = [part for part in tail.split(".") if part]
    return bool(base) and bool(parts) and all(part.isdigit() for part in parts)


def is_fingerprint_worthy(path: str) -> bool:
    """路径是否属于"指纹文件"（按扩展名判定；无后缀可执行文件走 :func:`has_binary_magic`）。"""
    name = path.rsplit("/", 1)[-1].lower()
    if not name:
        return False
    if _has_so_version_suffix(name):
        return True
    if name.endswith(".dll.a"):  # MinGW 导入库，先判多段后缀再判单段
        return True
    return Path(name).suffix in FINGERPRINT_EXTENSIONS


def is_native_binary(path: str) -> bool:
    """是否是原生库（而非字节码）。用于截断排序：原生库永远优先保留。"""
    name = path.rsplit("/", 1)[-1].lower()
    if _has_so_version_suffix(name):
        return True
    return Path(name).suffix in NATIVE_EXTENSIONS


def has_binary_magic(content: bytes) -> bool:
    """按内容魔数判定"这是不是一个二进制"（覆盖无后缀的可执行文件）。"""
    if not content:
        return False
    return content.startswith(BINARY_MAGICS)


def sha256_bytes(data: bytes) -> str:
    """文件级指纹用的哈希（唯一实现：采集侧与运行期共用，避免大小写/编码口径漂移）。"""
    return hashlib.sha256(data).hexdigest()


def is_evaluable(path: str, content: bytes | None = None) -> bool:
    """是否进入 L1 口径（扩展名命中 或 内容魔数命中）。"""
    if is_fingerprint_worthy(path):
        return True
    return has_binary_magic(content) if content is not None else False


# ── 索引与匹配 ──────────────────────────────────────────────


@dataclass(frozen=True)
class FileRef:
    """待归属的一个文件。"""

    path: str
    sha256: str
    #: None 表示"由调用方按路径扩展名推断"；扫到的真实文件应显式传 True/False
    is_binary: bool | None = None


@dataclass(frozen=True)
class Match:
    """一次命中。`confidence` 是强弱的唯一来源：hash > filename。"""

    component: str
    version: str
    ecosystem: str
    confidence: str
    file_path: str
    matched_path: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "confidence": self.confidence,
            "file": self.file_path,
            "matchedPath": self.matched_path,
        }


@dataclass
class Attribution:
    """归属结果。**任何使用方都必须把 `unrecognized_ratio` 与 `notice` 一起展示。**"""

    matches: list[Match] = field(default_factory=list)
    unrecognized: list[str] = field(default_factory=list)
    not_evaluated: list[str] = field(default_factory=list)
    ambiguous: list[dict[str, Any]] = field(default_factory=list)
    evaluated: int = 0
    unrecognized_ratio: float | None = None
    no_fingerprint_available: bool = False
    index_stats: dict[str, Any] = field(default_factory=dict)
    notice: str = ""

    @property
    def components(self) -> list[dict[str, Any]]:
        """按组件去重（一个组件的多个文件只报一次，保留最强证据）。"""
        best: dict[tuple[str, str, str], dict[str, Any]] = {}
        for match in self.matches:
            key = (match.ecosystem, match.component, match.version)
            current = best.get(key)
            if current is None or (current["confidence"] != "hash" and match.confidence == "hash"):
                best[key] = {
                    "ecosystem": match.ecosystem,
                    "component": match.component,
                    "version": match.version,
                    "confidence": match.confidence,
                    "matchedFiles": 0,
                }
            if best[key]["confidence"] == match.confidence:
                best[key]["matchedFiles"] += 1
        return list(best.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "evaluatedFiles": self.evaluated,
            "matchedFiles": len(self.matches),
            "unrecognizedFiles": len(self.unrecognized),
            "notEvaluatedFiles": len(self.not_evaluated),
            "unrecognizedRatio": self.unrecognized_ratio,
            "noFingerprintAvailable": self.no_fingerprint_available,
            "components": self.components,
            "matches": [match.to_dict() for match in self.matches],
            "ambiguous": self.ambiguous,
            "unrecognized": self.unrecognized[:50],
            "index": self.index_stats,
            "notice": self.notice,
        }


class BinaryFingerprintIndex:
    """指纹索引：sha256 → 组件；basename → 候选集合。

    加载刻意容错：库是**数据**，一条坏记录不该让整个能力不可用；但坏记录会
    `malformedRecords` 计数并在 `stats` 里暴露，不允许悄悄咽掉。
    """

    def __init__(self, payload: dict[str, Any]) -> None:
        self._by_sha256: dict[str, Match] = {}
        self._by_basename: dict[str, list[Match]] = {}
        #: 被截断收录的组件（库内只录了它的一部分文件）——直接影响未识别比例的可解释性
        self.truncated_components: dict[str, int] = {}
        malformed = 0
        for record in payload.get("records", []) or []:
            try:
                component = str(record["component"])
                version = str(record["version"])
                ecosystem = str(record["ecosystem"])
                files = record["files"]
            except (KeyError, TypeError):
                malformed += 1
                continue
            if not component or not version or not isinstance(files, list):
                malformed += 1
                continue
            if record.get("truncated"):
                self.truncated_components[f"{ecosystem}:{component}@{version}"] = int(
                    record.get("filesTruncated") or 0
                )
            for entry in files:
                try:
                    sha = str(entry["sha256"]).lower()
                    path = str(entry["path"])
                except (KeyError, TypeError):
                    malformed += 1
                    continue
                match = Match(
                    component=component,
                    version=version,
                    ecosystem=ecosystem,
                    confidence="hash",
                    file_path="",
                    matched_path=path,
                )
                self._by_sha256.setdefault(sha, match)
                self._by_basename.setdefault(path.rsplit("/", 1)[-1], []).append(match)

        self.stats = {
            "schemaVersion": str(payload.get("schemaVersion", "")),
            "generatedAt": str(payload.get("generatedAt", "")),
            "licenseListNote": "指纹库为数据文件，生产级全量库由 libpack platform/binary-fingerprints/ 分发",
            "records": len(payload.get("records", []) or []),
            "files": sum(len(record.get("files", []) or []) for record in payload.get("records", []) or []),
            "skippedTargets": len(payload.get("skipped", []) or []),
            "malformedRecords": malformed,
            "truncatedComponents": len(self.truncated_components),
        }
        if malformed:
            logger.warning("指纹库有 %d 条记录结构不合法，已跳过（见索引 stats.malformedRecords）", malformed)

    @classmethod
    def load(cls, path: str | Path) -> BinaryFingerprintIndex:
        """从契约 JSON 加载。文件不存在 → 抛 FileNotFoundError（由调用方决定如何提示）。"""
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(payload)

    @classmethod
    def load_if_available(cls, path: str | Path) -> BinaryFingerprintIndex | None:
        """库不存在时返回 None（调用方必须据此给出"指纹库未就绪"，不得静默当成"没有命中"）。"""
        try:
            return cls.load(path)
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return None

    @property
    def size(self) -> int:
        return len(self._by_sha256)

    def match(self, ref: FileRef) -> Match | None:
        """先哈希命中（强），再同名唯一命中（弱）；同名多候选视为歧义，不返回命中。"""
        hit = self._by_sha256.get(ref.sha256.lower())
        if hit is not None:
            return Match(
                component=hit.component,
                version=hit.version,
                ecosystem=hit.ecosystem,
                confidence="hash",
                file_path=ref.path,
                matched_path=hit.matched_path,
            )

        candidates = self._by_basename.get(ref.path.rsplit("/", 1)[-1], [])
        unique = {(item.component, item.version, item.ecosystem): item for item in candidates}
        if len(unique) == 1:
            only = next(iter(unique.values()))
            return Match(
                component=only.component,
                version=only.version,
                ecosystem=only.ecosystem,
                confidence="filename",
                file_path=ref.path,
                matched_path=only.matched_path,
            )
        return None

    def basename_candidates(self, path: str) -> list[Match]:
        """同名候选项（用于把"歧义"讲清楚，而不是黑盒地判未识别）。"""
        return self._by_basename.get(path.rsplit("/", 1)[-1], [])


def attribute_files(files: Iterable[FileRef], index: BinaryFingerprintIndex | None) -> Attribution:
    """对一批文件做归属，返回结果 + 口径说明。

    索引缺失（None）时返回 `no_fingerprint_available=True` 且 notice 写明"指纹库未就绪"，
    **绝不**返回"未识别比例 0"这种会被人读成"很干净"的结果。
    """
    file_list = list(files)
    attribution = Attribution(
        index_stats=index.stats if index else {},
    )

    if index is None:
        attribution.no_fingerprint_available = True
        attribution.not_evaluated = [ref.path for ref in file_list]
        attribution.notice = "二进制指纹库未就绪（未安装 libpack 且仓库内无种子样本）：本次不做二进制成分归属，不代表没有二进制成分"
        return attribution

    for ref in file_list:
        evaluable = ref.is_binary if ref.is_binary is not None else is_fingerprint_worthy(ref.path)
        if not evaluable:
            attribution.not_evaluated.append(ref.path)
            continue

        attribution.evaluated += 1
        hit = index.match(ref)
        if hit is not None:
            attribution.matches.append(hit)
            continue

        candidates = {(item.component, item.version) for item in index.basename_candidates(ref.path)}
        if len(candidates) > 1:
            attribution.ambiguous.append(
                {"file": ref.path, "candidates": sorted(f"{name}@{version}" for name, version in candidates)}
            )
        attribution.unrecognized.append(ref.path)

    if attribution.evaluated == 0:
        # "没有可查的" ≠ "查了没查到"
        attribution.no_fingerprint_available = True
        attribution.unrecognized_ratio = None
        attribution.notice = (
            "制品内没有可指纹匹配的二进制/字节码（既未命中、也无可比对的指纹文件）；"
            "常见原因：该生态的预编译产物由安装脚本另行下载或位于可选平台子包"
        )
        return attribution

    matched = len(attribution.matches)
    attribution.unrecognized_ratio = round((attribution.evaluated - matched) / attribution.evaluated, 4)
    if attribution.unrecognized_ratio > 0:
        attribution.notice = (
            f"{attribution.unrecognized_ratio:.1%} 的指纹文件未匹配到任何已知组件；"
            "未识别不等于安全，只是当前指纹库（种子样本）覆盖不到"
        )

    # 命中组件若在库内被截断收录，未识别比例会被系统性放大——必须点名，否则会被读成"库外组件很多"
    truncated_hits = sorted(
        {
            f"{match.ecosystem}:{match.component}@{match.version}"
            for match in attribution.matches
            if f"{match.ecosystem}:{match.component}@{match.version}" in index.truncated_components
        }
    )
    if truncated_hits:
        detail = "、".join(
            f"{item}（库内还缺 {index.truncated_components[item]} 个文件）" for item in truncated_hits[:3]
        )
        attribution.notice += (
            f"；注意：{detail} 属于「截断收录」，未匹配文件中有一部分只是没被收录，"
            "不能全部计入「库外组件」，该比例偏高是样本口径造成的"
        )
    return attribution


def default_index_path() -> Path:
    """仓库内种子样本路径（生产环境应用 libpack 提供的全量库覆盖，见模块文档）。"""
    return Path(__file__).resolve().parents[2] / "rules" / "binary-fingerprints.seed.json"
