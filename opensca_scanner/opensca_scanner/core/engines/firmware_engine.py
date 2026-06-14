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

        Returns:
            {
                "firmware": {"name", "size", "sha256", "format"},
                "components": [...],
                "unpacked": {"path", "file_count", "dirs"},
            }
        """
        firmware_path = Path(firmware_path)
        if not firmware_path.exists():
            raise FileNotFoundError(f"固件文件不存在: {firmware_path}")

        firmware_info = self._inspect_firmware(firmware_path)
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
