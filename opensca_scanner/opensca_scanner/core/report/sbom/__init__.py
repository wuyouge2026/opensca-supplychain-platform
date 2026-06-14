"""SBOM 生成模块。"""

from .cyclonedx_ext import generate_cyclonedx_sbom
from .gb_t_43698 import GB_SBOM_FIELDS, map_component_to_gb, validate_gb_sbom

__all__ = [
    "GB_SBOM_FIELDS",
    "map_component_to_gb",
    "validate_gb_sbom",
    "generate_cyclonedx_sbom",
]
