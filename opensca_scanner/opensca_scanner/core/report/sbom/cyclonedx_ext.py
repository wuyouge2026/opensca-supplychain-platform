"""CycloneDX SBOM 生成器（含 GB/T 43698 扩展字段）。"""

import json
from datetime import datetime
from typing import Any


def generate_cyclonedx_sbom(
    project_name: str,
    components: list,
    gb_entries: list[dict],
) -> dict:
    """生成 CycloneDX 1.5 格式 SBOM（含国标扩展字段）。
    
    Args:
        project_name: 项目名
        components: EnhancedComponent 列表
        gb_entries: 国标格式的 SBOM 条目
        
    Returns:
        CycloneDX JSON dict
    """
    cyclonedx_components = []
    for i, (ec, gb_entry) in enumerate(zip(components, gb_entries)):
        comp = ec.component
        cyclonedx_components.append({
            "bom-ref": f"pkg:{comp.purl or f'{comp.name}@{comp.version}'}",
            "type": "library",
            "name": comp.name,
            "version": comp.version,
            "description": f"{comp.vendor}/{comp.name}" if comp.vendor else comp.name,
            # 国标扩展字段
            "gb_sbom": gb_entry,
        })
    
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
    }
