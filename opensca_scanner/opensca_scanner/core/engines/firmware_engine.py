"""二进制固件分析引擎。

支持常见固件格式（bin、img、ubi 等）的组件识别与漏洞匹配。

工作流程:
    1. 上传固件 → 存储到工作目录
    2. binwalk 解包
    3. Trivy 扫描系统包
    4. ELF 二进制文件指纹匹配
    5. 合并结果 → 入库
"""

import hashlib
import logging
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# ── 常见固件魔数签名 ─────────────────────────

FIRMWARE_MAGIC: dict[str, list[bytes]] = {
    "squashfs": [b"hsqs", b"sqsh"],
    "ubifs": [b"UBI#"],
    "cpio": [b"070701", b"070702"],
    "gzip": [b"\x1f\x8b"],
    "lzma": [b"\x5d\x00"],
    "lzo": [b"\x89\x4c\x5a\x4f"],
}

ELF_MAGIC = b"\x7fELF"

# ── JAR/WAR 魔数 ────────────────────────────

JAR_MAGIC = b"PK\x03\x04"
# JAR 内特征文件
POM_PROPERTIES_PATTERN = "META-INF/maven/**/pom.properties"
MANIFEST_PATH = "META-INF/MANIFEST.MF"

# ── 已知开源组件指纹（名称 → 字符串特征） ────

OPENSOURCE_FINGERPRINTS: dict[str, list[str]] = {
    "openssl": ["OpenSSL", "SSLeay"],
    "libcurl": ["libcurl", "curl/"],
    "zlib": ["zlib version", "deflate"],
    "libpng": ["libpng", "PNG library"],
    "libjpeg": ["libjpeg", "JPEG library"],
    "libxml2": ["libxml2", "LIBXML"],
    "busybox": ["BusyBox", "busybox"],
    "dropbear": ["Dropbear", "dropbear"],
    "sqlite": ["SQLite", "sqlite"],
    "expat": ["expat", "XML_Parser"],
    "libpcap": ["libpcap", "pcap"],
    "ncurses": ["ncurses", "NCURSES"],
}

# ── 已知固件开源组件版本号模式 ────────────────

VERSION_PATTERNS = [
    re.compile(r"(?:openssl|OpenSSL)\s+(\d+\.\d+\.\d+[a-z]*)", re.IGNORECASE),
    re.compile(r"(?:libcurl|curl)\s+(\d+\.\d+\.\d+)", re.IGNORECASE),
    re.compile(r"zlib\s+version\s+(\d+\.\d+\.\d+)", re.IGNORECASE),
    re.compile(r"libpng\s+version\s+(\d+\.\d+\.\d+)", re.IGNORECASE),
    re.compile(r"libjpeg\s+version\s+(\d+[a-z]*)", re.IGNORECASE),
    re.compile(r"libxml2\s+(\d+\.\d+\.\d+)", re.IGNORECASE),
    re.compile(r"BusyBox\s+v(\d+\.\d+\.\d+)", re.IGNORECASE),
    re.compile(r"Dropbear\s+v(\d+\.\d+)", re.IGNORECASE),
    re.compile(r"SQLite\s+version\s+(\d+\.\d+\.\d+)", re.IGNORECASE),
]


class FirmwareAnalysisEngine:
    """固件分析引擎。"""

    def __init__(self, work_dir: str | None = None):
        self.work_dir = Path(work_dir or tempfile.mkdtemp(prefix="firmware_"))
        self.work_dir.mkdir(parents=True, exist_ok=True)

    # ── 公开 API ──────────────────────────────

    def analyze(self, firmware_path: str) -> dict[str, Any]:
        """完整固件分析流程。

        支持固件文件（bin/img/ubi）和 JAR/WAR 包。
        自动检测文件类型并选择对应的分析策略。

        Returns:
            {
                "firmware": {"name", "size", "sha256", "format"},
                "components": [...],
                "unpacked": {"path", "file_count", "dirs"},
                "type": "firmware|jar|war|unknown",
            }
        """
        firmware_path = Path(firmware_path)
        if not firmware_path.exists():
            raise FileNotFoundError(f"固件文件不存在: {firmware_path}")

        data = firmware_path.read_bytes()
        file_type = self._detect_archive_type(data)

        firmware_info = self._inspect_firmware(firmware_path)
        firmware_info["type"] = file_type

        if file_type in ("jar", "war"):
            components = self._analyze_jar_war(firmware_path)
            return {
                "firmware": firmware_info,
                "components": components,
                "unpacked": {"path": str(firmware_path), "file_count": 0, "dirs": 0},
            }

        unpack_dir = self._unpack_firmware(firmware_path)
        elf_components = self._analyze_elf_files(unpack_dir)
        system_components = self._scan_system_packages(unpack_dir)

        all_components = self._merge_components(elf_components, system_components)

        return {
            "firmware": firmware_info,
            "components": all_components,
            "unpacked": {
                "path": str(unpack_dir),
                "file_count": sum(1 for _ in unpack_dir.rglob("*") if _.is_file()),
                "dirs": sum(1 for _ in unpack_dir.rglob("*") if _.is_dir()),
            },
        }

    def cleanup(self) -> None:
        """清理工作目录。"""
        if self.work_dir.exists():
            shutil.rmtree(self.work_dir)
            logger.info("清理工作目录: %s", self.work_dir)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.cleanup()

    # ── 文件类型检测 ─────────────────────────

    @staticmethod
    def _detect_archive_type(data: bytes) -> str:
        """检测归档文件类型。
        
        优先检测 JAR/WAR（ZIP 格式含 META-INF），
        回退到固件格式检测。
        """
        if data[:4] == JAR_MAGIC:
            # ZIP 格式，检测是否为 JAR/WAR
            try:
                import zipfile
                from io import BytesIO
                with zipfile.ZipFile(BytesIO(data)) as zf:
                    names = [n.lower() for n in zf.namelist()]
                    if any("meta-inf/manifest.mf" in n for n in names):
                        if any(n.endswith('.class') for n in names):
                            return "jar"
                        return "war"
                    return "zip"
            except Exception:
                return "zip"
        return "unknown"

    # ── JAR/WAR 分析 ─────────────────────────

    def _analyze_jar_war(self, jar_path: Path) -> list[dict[str, Any]]:
        """分析 JAR/WAR 包中的组件依赖。

        解包后扫描:
        - META-INF/maven/**/pom.properties → Maven 坐标
        - META-INF/MANIFEST.MF → Bundle 信息
        - 包名特征 → 已知库匹配
        """
        components = []
        import zipfile
        from io import BytesIO

        data = jar_path.read_bytes()
        try:
            with zipfile.ZipFile(BytesIO(data)) as zf:
                # 1. 扫描 pom.properties 文件
                for name in zf.namelist():
                    if "pom.properties" in name and name.startswith("META-INF/maven/"):
                        try:
                            content = zf.read(name).decode("utf-8", errors="replace")
                            comp = self._parse_pom_properties(content, name)
                            if comp:
                                comp["source"] = "jar_maven"
                                comp["confidence"] = 0.95
                                components.append(comp)
                        except Exception as e:
                            logger.debug("解析 pom.properties 失败 %s: %s", name, e)

                # 2. 扫描 MANIFEST.MF
                if MANIFEST_PATH in zf.namelist() or "META-INF/MANIFEST.MF" in zf.namelist():
                    mf_path = MANIFEST_PATH if MANIFEST_PATH in zf.namelist() else "META-INF/MANIFEST.MF"
                    try:
                        content = zf.read(mf_path).decode("utf-8", errors="replace")
                        manifest_comps = self._parse_manifest(content)
                        components.extend(manifest_comps)
                    except Exception as e:
                        logger.debug("解析 MANIFEST.MF 失败: %s", e)

                # 3. 扫描包名特征
                class_files = [n for n in zf.namelist() if n.endswith(".class")]
                package_names = set()
                for cf in class_files:
                    parts = cf.split("/")
                    if len(parts) >= 2:
                        pkg = ".".join(parts[:-1])
                        package_names.add(pkg)
                pkg_comps = self._match_java_packages(package_names)
                components.extend(pkg_comps)

        except (zipfile.BadZipFile, Exception) as e:
            logger.warning("JAR/WAR 解析失败: %s", e)

        return self._deduplicate_components(components)

    @staticmethod
    def _parse_pom_properties(content: str, path: str) -> dict[str, Any] | None:
        """解析 Maven pom.properties 文件。

        Example:
            groupId=org.apache.logging.log4j
            artifactId=log4j-core
            version=2.17.1
        """
        props = {}
        for line in content.splitlines():
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                key, val = line.split("=", 1)
                props[key.strip()] = val.strip()

        group_id = props.get("groupId", "")
        artifact_id = props.get("artifactId", "")
        version = props.get("version", "")

        if group_id and artifact_id:
            name = f"{group_id}:{artifact_id}"
            return {
                "name": name,
                "version": version or "unknown",
                "source": "jar_maven",
                "file_path": path,
                "confidence": 0.95,
            }
        return None

    @staticmethod
    def _parse_manifest(content: str) -> list[dict[str, Any]]:
        """解析 MANIFEST.MF 提取 Bundle 依赖信息。"""
        components = []
        lines = content.splitlines()
        bundle_deps = []

        in_export = False
        for line in lines:
            is_continuation = line.startswith(" ") and in_export
            stripped = line.strip()
            if stripped.startswith("Import-Package:"):
                in_export = True
                bundle_deps.append(stripped.replace("Import-Package:", "").strip())
            elif is_continuation:
                bundle_deps[-1] += " " + stripped
            elif in_export:
                in_export = False

        for dep_line in bundle_deps:
            for dep in dep_line.split(","):
                dep = dep.strip()
                if dep:
                    # 提取 bundle 名称和版本
                    parts = dep.split(";")
                    pkg_name = parts[0].strip()
                    version = "unknown"
                    for p in parts[1:]:
                        if "version=" in p.lower():
                            v = p.split("=")[1].strip().strip('"').strip("'")
                            if v:
                                version = v
                    if pkg_name:
                        components.append({
                            "name": f"osgi:{pkg_name}",
                            "version": version,
                            "source": "jar_manifest",
                            "file_path": "META-INF/MANIFEST.MF",
                            "confidence": 0.7,
                        })

        # 提取 Bundle-Name 和 Bundle-Version
        bundle_name = ""
        bundle_version = ""
        for line in lines:
            line = line.strip()
            if line.startswith("Bundle-Name:"):
                bundle_name = line.split(":", 1)[1].strip()
            elif line.startswith("Bundle-Version:"):
                bundle_version = line.split(":", 1)[1].strip()
            elif line.startswith("Implementation-Title:"):
                if not bundle_name:
                    bundle_name = line.split(":", 1)[1].strip()
            elif line.startswith("Implementation-Version:"):
                if not bundle_version:
                    bundle_version = line.split(":", 1)[1].strip()

        if bundle_name:
            components.append({
                "name": bundle_name,
                "version": bundle_version or "unknown",
                "source": "jar_manifest",
                "file_path": "META-INF/MANIFEST.MF",
                "confidence": 0.8,
            })

        return components

    @staticmethod
    def _match_java_packages(package_names: set[str]) -> list[dict[str, Any]]:
        """通过 Java 包名特征匹配已知库。"""
        KNOWN_JAVA_PACKAGES: dict[str, list[str]] = {
            "org.apache.logging.log4j": ["log4j"],
            "org.apache.log4j": ["log4j-1.x"],
            "com.fasterxml.jackson": ["jackson"],
            "org.springframework": ["spring-framework"],
            "org.apache.commons": ["commons-*"],
            "com.google.guava": ["guava"],
            "io.netty": ["netty"],
            "org.apache.httpcomponents": ["httpclient"],
            "org.apache.tomcat": ["tomcat"],
            "org.eclipse.jetty": ["jetty"],
            "com.google.gson": ["gson"],
            "org.slf4j": ["slf4j"],
            "junit": ["junit"],
            "org.mockito": ["mockito"],
            "com.zaxxer.hikari": ["HikariCP"],
            "ch.qos.logback": ["logback"],
            "org.bouncycastle": ["bouncycastle"],
            "io.opentelemetry": ["opentelemetry"],
            "com.squareup.okhttp3": ["okhttp"],
            "com.squareup.retrofit2": ["retrofit"],
        }

        components = []
        matched = set()

        for pkg in sorted(package_names):
            for known_prefix, lib_names in KNOWN_JAVA_PACKAGES.items():
                if pkg.startswith(known_prefix):
                    for lib in lib_names:
                        if lib not in matched:
                            matched.add(lib)
                            # 尝试从版本号提取
                            components.append({
                                "name": lib,
                                "version": "detected",
                                "source": "jar_package_pattern",
                                "file_path": pkg.replace(".", "/"),
                                "confidence": 0.65,
                            })
                    break

        return components

    # ── 固件检测 ──────────────────────────────

    def _inspect_firmware(self, path: Path) -> dict[str, Any]:
        """检测固件基本信息。"""
        data = path.read_bytes()
        sha256 = hashlib.sha256(data).hexdigest()
        fmt = self._detect_format(data)

        return {
            "name": path.name,
            "size": len(data),
            "sha256": sha256,
            "format": fmt or "unknown",
        }

    @staticmethod
    def _detect_format(data: bytes) -> str | None:
        """通过魔数识别固件格式。"""
        for fmt, magics in FIRMWARE_MAGIC.items():
            for magic in magics:
                if data[: len(magic)] == magic:
                    return fmt
        return None

    # ── 固件解包 ──────────────────────────────

    def _unpack_firmware(self, firmware_path: Path) -> Path:
        """使用 binwalk 解包固件。"""
        unpack_dir = self.work_dir / "unpacked"
        unpack_dir.mkdir(parents=True, exist_ok=True)

        try:
            result = subprocess.run(
                ["binwalk", "-Me", "-r", "-q", "-o", str(unpack_dir), str(firmware_path)],
                capture_output=True,
                text=True,
                timeout=600,  # 10 分钟超时
            )
            if result.returncode != 0:
                logger.warning("binwalk 返回非零: %s", result.stderr[:200])
        except FileNotFoundError:
            logger.warning("binwalk 未安装，尝试直接复制固件")
            self._copy_fallback(firmware_path, unpack_dir)
        except subprocess.TimeoutExpired:
            logger.warning("binwalk 超时，使用已解包的部分结果")
        except Exception as e:
            logger.error("binwalk 执行失败: %s", e)
            self._copy_fallback(firmware_path, unpack_dir)

        return unpack_dir

    @staticmethod
    def _copy_fallback(src: Path, dst: Path) -> None:
        """binwalk 不可用时直接复制（供手动分析）。"""
        dst_path = dst / src.name
        shutil.copy2(str(src), str(dst_path))

    # ── ELF 分析 ──────────────────────────────

    def _analyze_elf_files(self, unpack_dir: Path) -> list[dict[str, Any]]:
        """扫描 ELF 文件中的开源组件指纹。"""
        components: list[dict[str, Any]] = []
        elf_files = []

        for f in unpack_dir.rglob("*"):
            if f.is_file() and f.stat().st_size > 0:
                try:
                    header = f.read_bytes()[:4]
                    if header == ELF_MAGIC:
                        elf_files.append(f)
                except (PermissionError, OSError):
                    continue

        logger.info("发现 %d 个 ELF 文件", len(elf_files))

        for elf_path in elf_files:
            try:
                strings = self._extract_strings(elf_path)
                matched = self._match_fingerprints(strings, elf_path)
                components.extend(matched)
            except Exception as e:
                logger.debug("分析 ELF %s 失败: %s", elf_path, e)

        return self._deduplicate_components(components)

    @staticmethod
    def _extract_strings(elf_path: Path) -> str:
        """提取 ELF 文件中的可打印字符串。"""
        try:
            result = subprocess.run(
                ["strings", str(elf_path)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            return result.stdout
        except (FileNotFoundError, subprocess.TimeoutExpired):
            # 回退：手动读取可打印字符
            data = elf_path.read_bytes()
            chars = []
            for b in data:
                if 32 <= b < 127:
                    chars.append(chr(b))
                else:
                    if len(chars) > 4:
                        chars.append("\n")
                    chars = []
            return "".join(
                c for c in (data.decode("latin-1")) if c.isprintable() or c in "\n\r\t"
            )

    def _match_fingerprints(
        self, strings: str, elf_path: Path
    ) -> list[dict[str, Any]]:
        """匹配开源组件指纹。"""
        components = []
        for name, signatures in OPENSOURCE_FINGERPRINTS.items():
            for sig in signatures:
                if sig in strings:
                    version = self._extract_version(name, strings)
                    components.append({
                        "name": name,
                        "version": version or "unknown",
                        "source": "elf_fingerprint",
                        "file_path": str(elf_path),
                        "confidence": 0.8 if version else 0.6,
                    })
                    break
        return components

    def _extract_version(self, component_name: str, strings: str) -> str | None:
        """从字符串中提取组件版本号。"""
        for pattern in VERSION_PATTERNS:
            if component_name.lower() in pattern.pattern.lower():
                match = pattern.search(strings)
                if match:
                    return match.group(1)
        return None

    # ── 系统包扫描 ────────────────────────────

    def _scan_system_packages(self, unpack_dir: Path) -> list[dict[str, Any]]:
        """使用 Trivy 扫描解包后的文件系统。"""
        try:
            result = subprocess.run(
                ["trivy", "fs", "--format", "json", str(unpack_dir)],
                capture_output=True,
                text=True,
                timeout=300,
            )
            if result.returncode != 0:
                logger.warning("Trivy 返回非零: %s", result.stderr[:200])
                return []

            import json
            data = json.loads(result.stdout)
            return self._parse_trivy_results(data)
        except FileNotFoundError:
            logger.warning("Trivy 未安装，跳过系统包扫描")
            return []
        except json.JSONDecodeError:
            logger.warning("Trivy 输出解析失败")
            return []
        except subprocess.TimeoutExpired:
            logger.warning("Trivy 超时")
            return []
        except Exception as e:
            logger.error("Trivy 扫描失败: %s", e)
            return []

    @staticmethod
    def _parse_trivy_results(data: dict) -> list[dict[str, Any]]:
        """解析 Trivy JSON 输出。"""
        components = []
        for result in data.get("Results", []):
            target = result.get("Target", "")
            for pkg in result.get("Packages", []):
                components.append({
                    "name": pkg.get("Name", ""),
                    "version": pkg.get("Version", ""),
                    "source": "trivy_fs",
                    "file_path": target,
                    "confidence": 0.9,
                })
        return components

    # ── 结果合并 ──────────────────────────────

    @staticmethod
    def _merge_components(
        elf: list[dict[str, Any]], system: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """合并 ELF 指纹和系统包扫描结果，去重。"""
        seen: set[str] = set()
        merged = []

        for comp in elf + system:
            key = f"{comp['name']}@{comp['version']}"
            if key not in seen:
                seen.add(key)
                merged.append(comp)

        return merged

    @staticmethod
    def _deduplicate_components(
        components: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """按 name+version 去重。"""
        seen: set[str] = set()
        result = []
        for comp in components:
            key = f"{comp['name']}@{comp['version']}"
            if key not in seen:
                seen.add(key)
                result.append(comp)
        return result
