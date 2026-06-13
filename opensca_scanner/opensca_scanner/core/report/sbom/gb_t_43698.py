"""GB/T 43698—2024 SBOM 字段映射。

国标 SBOM 必填字段与 CycloneDX/PURL 的映射关系。
"""

# 国标 SBOM 必填字段定义
GB_SBOM_FIELDS = [
    {"gb_field": "软件名称", "gb_key": "software_name", "source": "component.name"},
    {"gb_field": "版本号", "gb_key": "version", "source": "component.version"},
    {"gb_field": "供应商", "gb_key": "supplier", "source": "component.vendor"},
    {"gb_field": "许可证", "gb_key": "license", "source": "component.license_spdx_id"},
    {"gb_field": "软件包URL", "gb_key": "purl", "source": "component.purl"},
    {"gb_field": "依赖关系", "gb_key": "dependency", "source": "auto"},
    {"gb_field": "漏洞编号", "gb_key": "vuln_id", "source": "findings"},
    {"gb_field": "组件类型", "gb_key": "component_type", "source": "component.language"},
]


def map_component_to_gb(component, findings=None) -> dict:
    """将组件映射为国标 SBOM 字段格式。
    
    Args:
        component: Component 模型对象
        findings: 该组件的 Finding 列表（可选）
        
    Returns:
        符合国标格式的 SBOM 条目字典
    """
    entry = {}
    for field_def in GB_SBOM_FIELDS:
        key = field_def["gb_key"]
        source = field_def["source"]
        
        if source == "component.name":
            entry[key] = getattr(component, "name", "")
        elif source == "component.version":
            entry[key] = getattr(component, "version", "")
        elif source == "component.vendor":
            entry[key] = getattr(component, "vendor", "")
        elif source == "component.license_spdx_id":
            entry[key] = getattr(component, "license_spdx_id", "") or getattr(component, "license_name", "")
        elif source == "component.purl":
            entry[key] = getattr(component, "purl", "")
        elif source == "component.language":
            entry[key] = getattr(component, "language", "")
        elif source == "findings" and findings:
            vuln_ids = [f.rule_id for f in findings if f.category == "vulnerability"]
            entry[key] = "; ".join(vuln_ids)
        elif source == "auto":
            entry[key] = ""  # 依赖关系需从调用方获取
    
    return entry


def validate_gb_sbom(entries: list[dict]) -> list[str]:
    """校验 SBOM 是否满足国标必填字段要求。
    
    Args:
        entries: SBOM 条目列表（GB 格式）
        
    Returns:
        缺失字段说明列表（空列表=完全合规）
    """
    errors = []
    required_keys = [f["gb_key"] for f in GB_SBOM_FIELDS]
    for i, entry in enumerate(entries):
        for key in required_keys:
            if key not in entry:
                errors.append(f"条目 {i}: 缺少必填字段 '{key}'")
    return errors
