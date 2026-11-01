"""CycloneDX SBOM 生成器（含 GB/T 43698 扩展字段）。

提供符合 CycloneDX 1.5 标准和 GB/T 47020-2026 的 SBOM 生成能力。
功能包括：
- 组件哈希值（SHA256）
- 依赖关系边列表
- SBOM 数字签名
"""

import hashlib
import json
import logging
from datetime import datetime

logger = logging.getLogger(__name__)


_CYCLONDX_HASH_ALGS = {"MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-512", "BLAKE2b-256", "BLAKE2b-512"}


def _index_trivy_hashes(trivy_dependencies: dict | None) -> dict[str, list[dict]]:
    """从 trivy CycloneDX 文档索引真实制品哈希（G-12）。

    trivy 对能取到制品摘要的组件输出 ``hashes: [{alg, content}]``；
    以 purl 与 name@version 双键建立索引，供 SBOM 生成时优先使用。
    """
    index: dict[str, list[dict]] = {}
    for c in (trivy_dependencies or {}).get("components") or []:
        if not isinstance(c, dict):
            continue
        hashes = [
            {"alg": str(h.get("alg") or "").upper(), "content": str(h.get("content") or "")}
            for h in c.get("hashes") or []
            if isinstance(h, dict) and h.get("content")
            and str(h.get("alg") or "").upper() in _CYCLONDX_HASH_ALGS
        ]
        if not hashes:
            continue
        purl = str(c.get("purl") or "")
        name = str(c.get("name") or "")
        version = str(c.get("version") or "")
        if purl:
            index.setdefault(purl, hashes)
        if name and version:
            index.setdefault(f"{name}@{version}", hashes)
    return index


def _compute_component_hash(comp) -> str:
    """计算组件标识符的 SHA256 哈希。

    用 name + version + purl 的规范化字符串计算哈希，
    确保相同组件始终产生相同哈希。

    Args:
        comp: Component 模型对象

    Returns:
        SHA256 十六进制哈希字符串（64 字符）
    """
    identity = f"{comp.name}@{comp.version}"
    if comp.purl:
        identity = comp.purl
    # 也包含 vendor 和 language 以增加区分度
    if comp.vendor:
        identity += f"|{comp.vendor}"
    if comp.language:
        identity += f"|{comp.language}"
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def trivy_edges_to_bom_refs(
    trivy_doc: dict,
    components: list,
    root_ref: str = "",
) -> list[dict]:
    """把 trivy 的 CycloneDX 依赖关系映射到平台自己的 bom-ref 上。

    为什么必须映射：trivy 用 uuid 引用根节点/锁文件、用 purl 引用包，而平台 SBOM 的
    bom-ref 是自己生成的（purl 或 ``pkg:generic/name@version``）。不映射直接注入，
    得到的是一堆断链——图照样连不起来（实测踩过）。

    根节点（uuid 引用、类型为 application/file）统一映射到 ``root_ref``：
    否则“项目→直接依赖”这批最有价值的边会因为 ref 对不上而全部丢失。

    Args:
        trivy_doc: ``trivy fs --format cyclonedx`` 的输出
        components: 平台侧 EnhancedComponent 列表（建立 name@version → bom-ref 映射）
        root_ref: 根节点坐标；为空时根边丢弃（宁可不连，也不造假节点）

    Returns:
        ``[{"ref": bom_ref, "dependsOn": [bom_ref, ...]}]``
    """
    by_key: dict[str, str] = {}
    by_purl: dict[str, str] = {}
    for ec in components:
        comp = ec.component
        ref = comp.purl if comp.purl else f"pkg:generic/{comp.name}@{comp.version}"
        if comp.name and comp.version:
            by_key[f"{comp.name}@{comp.version}".lower()] = ref
        if comp.purl:
            by_purl[comp.purl] = ref

    trivy_components: dict[str, dict] = {}
    for entry in trivy_doc.get("components") or []:
        for key in (entry.get("bom-ref"), entry.get("purl")):
            if key:
                trivy_components[str(key)] = entry

    def resolve(reference: str) -> str:
        if not reference:
            return ""
        if reference in by_purl:
            return by_purl[reference]
        entry = trivy_components.get(reference) or {}
        # 根节点 / 锁文件（非 library 类型）：映射到根坐标
        if root_ref and entry and str(entry.get("type") or "") in {"application", "file"}:
            return root_ref
        name = entry.get("name")
        version = entry.get("version")
        if name and version:
            hit = by_key.get(f"{name}@{version}".lower())
            if hit:
                return hit
        if name:
            # 同名多版本时宁可不连，也不要指错（指错比缺失更难查）
            candidates = {v for k, v in by_key.items() if k.startswith(f"{str(name).lower()}@")}
            if len(candidates) == 1:
                return candidates.pop()
        return ""

    edges: list[dict] = []
    for item in trivy_doc.get("dependencies") or []:
        if not isinstance(item, dict):
            continue
        source = resolve(str(item.get("ref") or ""))
        if not source:
            continue
        targets = []
        for target_ref in item.get("dependsOn") or []:
            target = resolve(str(target_ref))
            if target and target != source and target not in targets:
                targets.append(target)
        if targets:
            edges.append({"ref": source, "dependsOn": targets})
    return edges


def build_dependency_graph(
    components: list,
    opensca_result=None,
    extra_edges: list[dict] | None = None,
) -> list[dict]:
    """构建依赖关系图。

    从 OpenSCAResult 中提取各组件的依赖关系。
    OpenSCA 的原始数据中，组件可能有 path 信息表示来源，
    但暂时没有显式的 dependsOn 列表。

    函数通过以下方式推断依赖关系：
    1. 如果 opensca_result 的 raw_json 中有 dependencies 字段，直接使用
    2. 否则，将最深路径的组件标记为"顶级依赖"（非间接依赖）
       - 如果有 vulnerabilities 关联到具体组件，说明该组件被直接使用

    Args:
        components: EnhancedComponent 列表
        opensca_result: OpenSCAResult 对象（可选）

    Returns:
        [{"ref": "bom-ref", "dependsOn": ["ref1", "ref2"]}, ...]
    """
    # 优先用调用方显式给出的边（如 trivy 的 CycloneDX 依赖关系）：
    # 它是真实依赖数据，而下面的推断只能“把最深路径当顶级依赖”，不是边。
    if extra_edges:
        return extra_edges

    dependency_edges = []

    # 尝试从原始 OpenSCA 输出中提取依赖关系
    raw_deps = None
    if opensca_result and hasattr(opensca_result, "raw_json"):
        raw_json = opensca_result.raw_json
        if isinstance(raw_json, dict):
            # OpenSCA 原始格式可能有 depends_on 或 dependencies 字段
            raw_deps = raw_json.get("dependencies") or raw_json.get("depends_on")

    if raw_deps:
        # 有原始依赖数据，直接转换
        bom_ref_map = {}
        for ec in components:
            comp = ec.component
            ref = comp.purl if comp.purl else f"pkg:generic/{comp.name}@{comp.version}"
            bom_ref_map[comp.name] = ref

        for dep in raw_deps:
            dep_ref = bom_ref_map.get(dep.get("name"))
            if dep_ref:
                depends = []
                for d_name in dep.get("depends", []):
                    d_ref = bom_ref_map.get(d_name)
                    if d_ref:
                        depends.append(d_ref)
                if depends:
                    dependency_edges.append({"ref": dep_ref, "dependsOn": depends})

    if not dependency_edges:
        # 无原始数据：标记所有组件为独立，生成空的依赖关系
        for ec in components:
            comp = ec.component
            ref = comp.purl if comp.purl else f"pkg:generic/{comp.name}@{comp.version}"
            dependency_edges.append({"ref": ref, "dependsOn": []})

    return dependency_edges


def generate_cyclonedx_sbom(
    project_name: str,
    components: list,
    gb_entries: list[dict],
    opensca_result=None,
    trivy_dependencies: dict | None = None,
) -> dict:
    """生成 CycloneDX 1.5 格式 SBOM（含国标扩展字段）。

    Args:
        project_name: 项目名
        components: EnhancedComponent 列表
        gb_entries: 国标格式的 SBOM 条目
        opensca_result: OpenSCAResult 对象（可选，用于生成依赖关系）
    Returns:
        CycloneDX JSON dict
    """
    # G-12：真实制品哈希索引（trivy CycloneDX 文档里带 hashes 的组件），
    # 按 purl 与 name@version 双键索引；取不到时回退标识哈希并标注来源
    artifact_hashes = _index_trivy_hashes(trivy_dependencies)

    cyclonedx_components = []
    for _i, (ec, gb_entry) in enumerate(zip(components, gb_entries, strict=False)):
        comp = ec.component
        identity_hash = _compute_component_hash(comp)

        # Use normalized purl as bom-ref
        bom_ref = comp.purl if comp.purl else f"pkg:generic/{comp.name}@{comp.version}"

        real_hashes = artifact_hashes.get(bom_ref) or artifact_hashes.get(
            f"{comp.name}@{comp.version}"
        ) or []
        if real_hashes:
            hashes_entry = real_hashes
            hash_source = "artifact"
        else:
            hashes_entry = [{"alg": "SHA-256", "content": identity_hash}]
            hash_source = "identity"
        gb_entry = {**gb_entry, "hash_source": hash_source}

        component_entry = {
            "bom-ref": bom_ref,
            "type": "library",
            "name": comp.name,
            "version": comp.version,
            "hashes": hashes_entry,
            "description": f"{comp.vendor}/{comp.name}" if comp.vendor else comp.name,
            # 国标扩展字段（hash_source 说明哈希来源：artifact=制品内容，identity=标识符派生）
            "gb_sbom": gb_entry,
        }

        # Add purl if available
        if comp.purl:
            component_entry["purl"] = comp.purl

        # Add group (namespace) for maven/nuget packages
        if comp.vendor:
            component_entry["group"] = comp.vendor

        # Add externalReferences from raw_metadata
        refs = []
        if comp.raw_metadata:
            for src_key in ["source_repository_url", "vcs_url", "repository_url", "homepage"]:
                val = comp.raw_metadata.get(src_key, "")
                if val:
                    ref_type = {
                        "source_repository_url": "vcs",
                        "vcs_url": "vcs",
                        "repository_url": "distribution",
                        "homepage": "website",
                    }.get(src_key, "other")
                    refs.append({"type": ref_type, "url": val})
        if refs:
            component_entry["externalReferences"] = refs

        cyclonedx_components.append(component_entry)

    # 构建依赖关系：优先用 trivy 的 CycloneDX 依赖关系（真实边），
    # 拿不到时才回落到原来的“按最深路径推断顶级依赖”（那不是边，图连不起来）。
    root_ref = f"pkg:generic/{project_name}:root" if project_name else ""
    extra_edges = (
        trivy_edges_to_bom_refs(trivy_dependencies, components, root_ref)
        if trivy_dependencies
        else []
    )
    if extra_edges and root_ref and any(edge["ref"] == root_ref for edge in extra_edges):
        # 根节点也写成组件：否则边指向的 ref 在 components 里不存在，
        # 下游（图分析、SBOM 消费者）会把它当断链丢弃。
        cyclonedx_components.append(
            {
                "bom-ref": root_ref,
                "type": "application",
                "name": project_name,
                "version": "",
                "description": f"{project_name}（项目根节点，由 trivy 依赖关系推导）",
            }
        )
    dependencies = build_dependency_graph(components, opensca_result, extra_edges=extra_edges)

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{project_name}-{datetime.now().strftime('%Y%m%d%H%M%S')}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{"vendor": "opensca-scanner", "name": "OpenSCA Scanner"}],
            "component": {
                "name": project_name,
                "type": "application",
            },
        },
        "components": cyclonedx_components,
        "dependencies": dependencies,
    }


def sign_sbom(
    sbom_data: dict,
    private_key_path: str = "",
    signature_type: str = "jws",
) -> dict:
    """对 SBOM 进行数字签名。

    支持两种签名方式：
    1. JWS（JSON Web Signature）：将整个 SBOM JSON 的哈希用私钥签名
    2. PGP：使用 GPG 签名

    Args:
        sbom_data: CycloneDX SBOM dict
        private_key_path: 私钥路径（可选）
        signature_type: "jws"（默认）或 "pgp"

    Returns:
        添加 signature 字段后的 SBOM dict
    """
    if not private_key_path:
        # 无私钥，仍然生成一个签名占位（记录算法）
        sbom_data["signature"] = {
            "algorithm": "SHA-256",
            "signer": {"name": "opensca-scanner"},
            "value": "UNSIGNED",
        }
        return sbom_data

    try:
        if signature_type == "jws":
            import base64

            from cryptography.hazmat.backends import default_backend
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding

            # 加载私钥
            with open(private_key_path, "rb") as f:
                private_key = serialization.load_pem_private_key(
                    f.read(), password=None, backend=default_backend()
                )

            # 对 SBOM 的规范化 JSON 签名
            sbom_str = json.dumps(sbom_data, separators=(",", ":"), sort_keys=True)
            signature = private_key.sign(
                sbom_str.encode("utf-8"),
                padding.PKCS1v15(),
                hashes.SHA256(),
            )

            sbom_data["signature"] = {
                "algorithm": "SHA-256",
                "signer": {"name": "opensca-scanner"},
                "value": base64.b64encode(signature).decode("utf-8"),
            }

        elif signature_type == "pgp":
            import subprocess
            import tempfile

            # 使用 GPG 签名
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", delete=False
            ) as f:
                json.dump(sbom_data, f, separators=(",", ":"), sort_keys=True)
                tmp_path = f.name

            subprocess.run(
                ["gpg", "--detach-sign", "--armor", tmp_path],
                capture_output=True, text=True,
            )

            import os
            sig_path = tmp_path + ".asc"
            if os.path.exists(sig_path):
                with open(sig_path) as f:
                    sig_value = f.read()
                os.unlink(sig_path)
                os.unlink(tmp_path)

                sbom_data["signature"] = {
                    "algorithm": "PGP",
                    "signer": {"name": "opensca-scanner"},
                    "value": sig_value,
                }
    except ImportError:
        # cryptography 未安装，回退到 JWS 算法标记
        sbom_data["signature"] = {
            "algorithm": "SHA-256",
            "signer": {"name": "opensca-scanner"},
            "value": "SIGNING_DISABLED",
            "note": "Install cryptography package to enable signing",
        }
    except Exception as e:
        logger.warning("SBOM 签名失败: %s", e)
        sbom_data["signature"] = {
            "algorithm": "SHA-256",
            "signer": {"name": "opensca-scanner"},
            "value": "SIGNING_FAILED",
            "error": str(e),
        }

    return sbom_data
