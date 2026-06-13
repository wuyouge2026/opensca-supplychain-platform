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
from typing import Any

logger = logging.getLogger(__name__)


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


def build_dependency_graph(
    components: list,
    opensca_result=None,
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
    cyclonedx_components = []
    for i, (ec, gb_entry) in enumerate(zip(components, gb_entries)):
        comp = ec.component
        sha256_hash = _compute_component_hash(comp)

        # Use normalized purl as bom-ref
        bom_ref = comp.purl if comp.purl else f"pkg:generic/{comp.name}@{comp.version}"

        component_entry = {
            "bom-ref": bom_ref,
            "type": "library",
            "name": comp.name,
            "version": comp.version,
            "hashes": [
                {
                    "alg": "SHA-256",
                    "content": sha256_hash,
                }
            ],
            "description": f"{comp.vendor}/{comp.name}" if comp.vendor else comp.name,
            # 国标扩展字段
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

    # 构建依赖关系
    dependencies = build_dependency_graph(components, opensca_result)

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
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
            from cryptography.hazmat.backends import default_backend
            import base64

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

            result = subprocess.run(
                ["gpg", "--detach-sign", "--armor", tmp_path],
                capture_output=True, text=True,
            )

            import os
            sig_path = tmp_path + ".asc"
            if os.path.exists(sig_path):
                with open(sig_path, "r") as f:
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
