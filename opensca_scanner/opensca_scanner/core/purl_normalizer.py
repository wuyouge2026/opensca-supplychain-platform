"""PURL (Package URL) 规范化工具。

提供 PURL 的生成、规范化、验证功能。
符合 PURL 规范：https://github.com/package-url/purl-spec
"""

import logging
import re

logger = logging.getLogger(__name__)

# 生态系统映射：语言 → PURL 包类型
ECOSYSTEM_MAP = {
    "python": "pypi",
    "javascript": "npm",
    "java": "maven",
    "golang": "golang",
    "rust": "cargo",
    "ruby": "gem",
    "php": "packagist",
    "dotnet": "nuget",
    "csharp": "nuget",
    "swift": "swift",
    "kotlin": "maven",
    "scala": "maven",
    "cpp": "conan",
    "c++": "conan",
    "dart": "pub",
    "typescript": "npm",
    "js": "npm",
    "ts": "npm",
}


def generate_purl(component) -> str:
    """从组件元数据生成 PURL。

    Format: pkg:type/namespace/name@version

    Rules:
    1. Map language to type via ECOSYSTEM_MAP
    2. If language is empty, use 'generic' as type
    3. If vendor exists, use as namespace (lowercase)
    4. For npm scoped packages (name starts with @), use the scope as namespace
       e.g. @angular/core → pkg:npm/%40angular/core@17.0.0 (encode @ as %40)
    5. For maven packages with vendor, format vendor/name
       e.g. org.example:lib-a → maven/org.example/lib-a@1.0.0
    6. All lowercase per PURL spec
    7. If no namespace, omit the namespace segment
       e.g. pkg:pypi/requests@2.28.0 (not pkg:pypi//requests@2.28.0)

    Args:
        component: Component model object (has name, version, language, vendor, purl fields)

    Returns:
        str: Generated PURL string
    """
    name = component.name
    version = component.version
    language = component.language or ""
    vendor = component.vendor or ""

    if not name:
        return ""

    # 1. Map language to package type
    pkg_type = ECOSYSTEM_MAP.get(language.lower().strip(), "generic")

    # Normalize name and version to lowercase
    name = name.lower().strip()
    version = version.lower().strip()

    # 2. Determine namespace
    namespace = ""

    # Handle npm scoped packages (name starts with @)
    if pkg_type == "npm" and name.startswith("@"):
        parts = name.split("/", 1)
        if len(parts) == 2:
            # Encode @ as %40 in the scope/namespace
            namespace = "%40" + parts[0][1:]  # remove leading @, then prepend %40
            name = parts[1]

    # Handle maven packages with vendor
    elif pkg_type == "maven" and vendor:
        namespace = vendor.lower().strip()

    # Generic vendor as namespace
    elif vendor:
        namespace = vendor.lower().strip()

    # 3. Build PURL
    if namespace:
        return f"pkg:{pkg_type}/{namespace}/{name}@{version}"
    else:
        return f"pkg:{pkg_type}/{name}@{version}"


def normalize_purl(purl: str, component=None) -> str:
    """规范化 PURL 字符串。

    Operations:
    1. Strip whitespace
    2. Ensure lowercase
    3. Ensure starts with 'pkg:' prefix (add if missing)
    4. Validate basic structure
    5. If empty string, try to generate via generate_purl() if component provided
    6. Handle scoped npm packages (encode @ as %40 in path)

    For scoped npm packages: if the purl contains @ in the path part (after pkg:npm/),
    encode it as %40 in the version-less part to comply with PURL spec.

    Args:
        purl: Raw PURL string
        component: Optional Component for fallback generation

    Returns:
        str: Normalized PURL string
    """
    if not purl:
        if component:
            return generate_purl(component)
        return ""

    purl = purl.strip()

    # Lowercase first (before prefix check to handle case variations)
    purl = purl.lower()

    # Ensure starts with 'pkg:'
    if not purl.startswith("pkg:"):
        purl = "pkg:" + purl

    # Handle scoped npm packages: encode @ as %40 in the path part
    # Pattern: pkg:npm/@scope/name@version → pkg:npm/%40scope/name@version
    if purl.startswith("pkg:npm/"):
        path_after_type = purl[8:]  # everything after 'pkg:npm/'
        # Find all @ positions to distinguish version separator from scope marker
        at_positions = [i for i, c in enumerate(path_after_type) if c == "@"]
        if len(at_positions) >= 2:
            # Multiple @ signs: the last one is the version separator
            last_at = at_positions[-1]
            path_part = path_after_type[:last_at]
            version_part = path_after_type[last_at:]
            # Encode @ in path part (but don't double-encode %40)
            path_part = path_part.replace("@", "%40")
            purl = f"pkg:npm/{path_part}{version_part}"
        elif len(at_positions) == 1 and path_after_type.startswith("@"):
            # Single @ at the start = scoped package without version
            path_part = path_after_type.replace("@", "%40", 1)
            purl = f"pkg:npm/{path_part}"

    return purl


_VALIDATE_PURL_RE = re.compile(
    r"^pkg:"                          # scheme
    r"[a-zA-Z][a-zA-Z0-9._-]*"       # type
    r"(/[a-zA-Z0-9._~%!$&'()*+,;=-]+)?"      # optional namespace
    r"/[a-zA-Z0-9._~%!$&'()*+,;=-]+"          # name (required)
    r"(@[a-zA-Z0-9._~%!$&'()*+,;=-]+)?"       # optional version
    r"(\?[a-zA-Z0-9._~%!$&'()*+,;=/?:@-]+)?"  # optional qualifiers
    r"(#[a-zA-Z0-9._~%!$&'()*+,;=/?:@-]+)?"   # optional subpath
    r"$"
)


def validate_purl(purl: str) -> bool:
    """验证 PURL 字符串的格式。

    Valid: pkg:type/name@version or pkg:type/namespace/name@version
    - Must start with 'pkg:'
    - Must have a type
    - Must have a name
    - Version is optional

    Args:
        purl: PURL string to validate

    Returns:
        bool: True if valid
    """
    if not purl:
        return False

    purl = purl.strip()

    if not purl.startswith("pkg:"):
        return False

    # Remove 'pkg:' prefix
    rest = purl[4:]

    if not rest:
        return False

    # Split by '/'
    parts = rest.split("/")

    # First part is the type
    pkg_type = parts[0]
    if not pkg_type:
        return False

    if len(parts) == 2:
        # pkg:type/name@version or pkg:type/name
        name_part = parts[1]
        if not name_part:
            return False
        if "@" in name_part:
            name, _version = name_part.split("@", 1)
            if not name:
                return False
        return True

    elif len(parts) == 3:
        # pkg:type/namespace/name@version or pkg:type/namespace/name
        namespace = parts[1]
        name_part = parts[2]
        if not namespace or not name_part:
            return False
        if "@" in name_part:
            name, _version = name_part.split("@", 1)
            if not name:
                return False
        return True

    return False
