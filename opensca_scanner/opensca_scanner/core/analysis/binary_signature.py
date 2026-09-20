"""L2 签名判定：哈希未命中时，用**可复核的内容证据**推断组件与版本族。

目标场景（用户原话）："能在哈希未命中的情况下判断'这是 openssl 1.1.x 编译产物'"。

## 证据分级（决定了结论能有多硬）

| 证据 | 说明 | claim | 置信档 |
|---|---|---|---|
| `banner` | 组件自己打印/内嵌的版本横幅，如 `OpenSSL 1.1.1w  11 Sep 2023` | `embedded`（或 `self`，见下） | `L2-banner` |
| `soname` | **该二进制自身**的 SONAME，如 `libssl.so.1.1` | `self` | `L2-abi` |
| `needed` | 依赖声明（ELF `DT_NEEDED`），如 `libssl.so.1.1` | `reference` | `L2-abi` |
| `abi-version` | ABI 版本需求符号，如 `OPENSSL_1_1_0`、`GLIBC_2.34` | `reference` | `L2-abi` |
| `pe-import` | PE 导入表里的 DLL，如 `libssl-1_1-x64.dll` | `reference` | `L2-abi` |

## 两条硬约束（否则 L2 会变成"猜"）

1. **不靠符号名定罪**：`deflateInit_`、`SSL_CTX_new` 这类**被引用**的符号只能说明"这个二进制调用了某库"，
   不能说明"它就是某库"。因此规则表里**没有**纯符号规则——符号只作为横幅命中的辅助佐证
   （同组件横幅 + 符号同时出现时不改变 claim，也不提档）。
2. **claim 必须显式**：`self`（制品即该组件）/ `embedded`（制品里含该组件的代码或横幅，例如静态链接）/
   `reference`（制品依赖该组件）。把 `reference` 当 `self` 报出去，就是"把依赖说成自带"。

版本口径：能拿到确切版本就报 `version`（如 `1.1.1w`），同时给出 `versionFamily`（`1.1.x`）；
只拿到 ABI 版本需求时**只报族**（`1.1.x`）+ `version=""`——不拿 ABI 数字编造补丁号。
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from opensca_scanner.core.analysis.binary_content import BinaryMetadata

logger = logging.getLogger(__name__)

#: 证据类型 → 默认 claim（规则表可覆盖，例如 soname 规则固定为 self）
KIND_CLAIM = {
    "banner": "embedded",
    "soname": "self",
    "needed": "reference",
    "abi-version": "reference",
    "pe-import": "reference",
}

KIND_CONFIDENCE = {
    "banner": "L2-banner",
    "soname": "L2-abi",
    "needed": "L2-abi",
    "abi-version": "L2-abi",
    "pe-import": "L2-abi",
}


@dataclass(frozen=True)
class SignatureRule:
    id: str
    component: str
    kind: str
    pattern: re.Pattern[str]
    claim: str
    source: str
    note: str = ""
    #: 该组件在文件系统里的已知库名（去掉版本后缀），用于判断"这个二进制是不是它自己"。
    #: 刻意用**显式别名**而不是前缀猜测：`libssl` → `openssl` 这种映射必须写在数据里，
    #: 否则"猜"会悄悄混进 self 判定。
    self_names: tuple[str, ...] = ()


@dataclass(frozen=True)
class DeepFinding:
    """一条 L2 结论。**`evidence` 必须能指回文件内容**，否则不该输出。"""

    component: str
    version: str
    versionFamily: str
    claim: str
    confidence: str
    ruleId: str
    kind: str
    evidence: str
    source: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "version": self.version,
            "versionFamily": self.versionFamily,
            "claim": self.claim,
            "confidence": self.confidence,
            "ruleId": self.ruleId,
            "kind": self.kind,
            "evidence": self.evidence[:200],
        }


@dataclass
class DeepAttribution:
    file_path: str = ""
    findings: list[DeepFinding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    notice: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file_path,
            "findings": [item.to_dict() for item in self.findings],
            "components": sorted({item.component for item in self.findings}),
            "metadata": self.metadata,
            "notice": self.notice,
        }


class SignatureSet:
    """规则集合。规则表是**数据**，加载失败就明确报错（不静默降级成"没有签名"）。"""

    def __init__(self, rules: list[SignatureRule], version: str = "") -> None:
        self.rules = rules
        self.version = version

    @classmethod
    def load(cls, path: str | Path) -> "SignatureSet":
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        rules: list[SignatureRule] = []
        for raw in payload.get("rules", []):
            try:
                rules.append(
                    SignatureRule(
                        id=str(raw["id"]),
                        component=str(raw["component"]),
                        kind=str(raw["kind"]),
                        pattern=re.compile(str(raw["pattern"])),
                        claim=str(raw.get("claim") or KIND_CLAIM[str(raw["kind"])]),
                        source=str(raw.get("source", "")),
                        note=str(raw.get("note", "")),
                        self_names=tuple(str(item).lower() for item in (raw.get("selfNames") or [])),
                    )
                )
            except (KeyError, re.error) as exc:  # 规则写错就跳过并留痕，但不影响其它规则
                logger.warning("签名规则不合法，已跳过: %s (%s)", raw, exc)
        return cls(rules, str(payload.get("generatedAt", "")))

    @classmethod
    def load_if_available(cls, path: str | Path) -> "SignatureSet | None":
        try:
            return cls.load(path)
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return None

    def match(self, meta: BinaryMetadata, file_path: str = "") -> list[DeepFinding]:
        """对一份提取结果跑规则；同一组件同一 claim 只保留**证据最强**的一条。"""
        self_names = {file_path.rsplit("/", 1)[-1].lower(), meta.soname.lower()}
        best: dict[tuple[str, str], DeepFinding] = {}

        for rule in self.rules:
            for evidence, claim_override in self._candidates(rule, meta):
                matched = rule.pattern.search(evidence)
                if not matched:
                    continue
                groups = matched.groupdict()
                version = (groups.get("version") or "").strip()
                family = _normalize_family(groups.get("family") or "") or _family_from_version(version)

                claim = claim_override or rule.claim
                if claim == "embedded" and _looks_like_self(rule, self_names):
                    # 横幅说的组件正好就是这个二进制自己（文件名/SONAME 对上规则的显式别名）→ 才能说 self
                    claim = "self"

                finding = DeepFinding(
                    component=rule.component,
                    version=version,
                    versionFamily=family,
                    claim=claim,
                    confidence=KIND_CONFIDENCE.get(rule.kind, "L2-abi"),
                    ruleId=rule.id,
                    kind=rule.kind,
                    evidence=evidence,
                    source=rule.source,
                )
                key = (finding.component, finding.claim)
                current = best.get(key)
                if current is None or _is_stronger(finding, current):
                    best[key] = finding
        return sorted(best.values(), key=lambda item: (item.component, item.claim))

    def _candidates(self, rule: SignatureRule, meta: BinaryMetadata):
        """按证据类型取候选文本（含 claim 覆盖：只有 soname 规则才是 self）。"""
        if rule.kind == "banner":
            for text in meta.strings:
                yield text, None
            if meta.comment:
                yield meta.comment, None
        elif rule.kind == "soname":
            if meta.soname:
                yield meta.soname, "self"
        elif rule.kind == "needed":
            for item in meta.needed:
                yield item, None
        elif rule.kind == "abi-version":
            for item in meta.abi_versions:
                yield item, None
            # PE 里没有 ELF 式 ABI 版本符号，改用导入表 DLL 名（规则可复用同一 pattern 风格）
            for dll in meta.pe_imports:
                yield dll, None
        elif rule.kind == "pe-import":
            for dll in meta.pe_imports:
                yield dll, None


def _is_stronger(candidate: DeepFinding, current: DeepFinding) -> bool:
    """同一组件同一 claim 下，谁的证据更硬：有版本 > 无版本；banner > abi。"""
    rank = {"L2-banner": 2, "L2-abi": 1}
    candidate_score = (bool(candidate.version), rank.get(candidate.confidence, 0))
    current_score = (bool(current.version), rank.get(current.confidence, 0))
    return candidate_score > current_score


def _looks_like_self(rule: SignatureRule, self_names: set[str]) -> bool:
    """二进制自身的名字/SONAME 是否指向该组件（用于把 embedded 提升为 self）。

    只看规则里登记的**显式别名**（如 openssl ← libssl/libcrypto、zlib ← libz）：
    没有登记就一律不说 self——宁可少报一个 self，也不能把"包含"说成"就是"。
    """
    if not rule.self_names:
        return False
    for name in self_names:
        if not name:
            continue
        base = name
        for suffix in (".so", ".dll", ".dylib", ".exe", ".node"):
            base = base.split(suffix)[0]
        base = base.lstrip("lib")
        # 去掉纯数字尾巴：libz.so.1 → z；libpng16 → png16（保留数字，别名里写着 png16）
        if base in rule.self_names:
            return True
    return False


def _normalize_family(raw: str) -> str:
    """把 `1_1` / `1.1` / `1` 规范成 `1.1.x` / `1.x`。"""
    if not raw:
        return ""
    parts = [item for item in raw.replace("_", ".").split(".") if item.isdigit()]
    if not parts:
        return ""
    return ".".join(parts[:2]) + ".x"


def _family_from_version(version: str) -> str:
    """从确切版本推版本族：`1.1.1w` → `1.1.x`；`8.4.0` → `8.4.x`。"""
    if not version:
        return ""
    parts = [item for item in re.split(r"[._\-]", version) if item]
    numeric = [item for item in parts if item.isdigit()]
    if len(numeric) >= 2:
        return f"{numeric[0]}.{numeric[1]}.x"
    if len(numeric) == 1:
        return f"{numeric[0]}.x"
    return ""


def deep_scan(data: bytes, signatures: SignatureSet | None, file_path: str = "") -> DeepAttribution:
    """对一份二进制内容做 L2 判定。

    规则表缺失时返回明确说明（`signaturesAvailable=false`），**不返回空结论**——
    空结论看起来像"这个二进制没有任何已知组件"。
    """
    from opensca_scanner.core.analysis.binary_content import extract_metadata

    attribution = DeepAttribution(file_path=file_path)
    if signatures is None:
        attribution.metadata = {"signaturesAvailable": False}
        attribution.notice = "L2 签名规则表未就绪：本次未做节区/符号级判定，不代表二进制内没有已知组件"
        return attribution

    meta = extract_metadata(data)
    attribution.metadata = meta.to_dict()
    attribution.metadata["signaturesAvailable"] = True
    if meta.parseError:
        attribution.notice = f"结构解析未完成（{meta.parseError}），仅基于字符串证据判定"
    attribution.findings = signatures.match(meta, file_path)
    return attribution


def default_signature_path() -> Path:
    return Path(__file__).resolve().parents[2] / "rules" / "binary-signatures.json"