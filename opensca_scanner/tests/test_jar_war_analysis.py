"""JAR/WAR 解包分析和 binary/upload API 测试。"""

import json
import os
import tempfile
import zipfile
from pathlib import Path

import pytest

from opensca_scanner.core.engines.firmware_engine import (
    FirmwareAnalysisEngine,
)


class TestJarWarDetection:
    """JAR/WAR 魔数检测和文件类型识别测试。"""

    def _create_jar_bytes(self, files: dict[str, bytes]) -> bytes:
        """创建内存中的 ZIP/JAR 文件。"""
        import io
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
            for name, content in files.items():
                zf.writestr(name, content)
        return buf.getvalue()

    def test_jar_detection(self):
        """验证 JAR 文件类型检测。"""
        data = self._create_jar_bytes({
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
            "com/example/Main.class": b"\xca\xfe\xba\xbe",
        })
        assert FirmwareAnalysisEngine._detect_archive_type(data) == "jar"

    def test_war_detection(self):
        """验证 WAR 文件类型检测（无 .class 但有 MANIFEST.MF）。"""
        data = self._create_jar_bytes({
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
            "WEB-INF/web.xml": "<web-app/>",
        })
        assert FirmwareAnalysisEngine._detect_archive_type(data) == "war"

    def test_plain_zip_detection(self):
        """验证普通 ZIP 不被误判为 JAR。"""
        data = self._create_jar_bytes({
            "README.txt": "Hello",
            "data.csv": "a,b,c",
        })
        assert FirmwareAnalysisEngine._detect_archive_type(data) == "zip"

    def test_unknown_format(self):
        """验证非 ZIP 格式返回 unknown。"""
        data = b"\x00\x01\x02\x03" * 100
        assert FirmwareAnalysisEngine._detect_archive_type(data) == "zip"

    def test_unknown_format(self):
        """验证非 ZIP 格式返回 unknown。"""
        data = b"\x00\x01\x02\x03" * 100
        assert FirmwareAnalysisEngine._detect_archive_type(data) == "unknown"

    def test_elf_format(self):
        """验证 ELF 返回 unknown（由外部检测）。"""
        data = b"\x7fELF" + b"\x00" * 100
        assert FirmwareAnalysisEngine._detect_archive_type(data) == "unknown"


class TestPomPropertiesParsing:
    """pom.properties 解析测试。"""

    def test_parse_log4j_pom(self):
        """验证 log4j pom.properties 解析。"""
        content = """groupId=org.apache.logging.log4j
artifactId=log4j-core
version=2.17.1
"""
        entry = FirmwareAnalysisEngine._parse_pom_properties(content, "META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties")
        assert entry is not None
        assert entry["name"] == "org.apache.logging.log4j:log4j-core"
        assert entry["version"] == "2.17.1"
        assert entry["source"] == "jar_maven"

    def test_parse_spring_boot_pom(self):
        """验证 Spring Boot pom.properties 解析。"""
        content = """groupId=org.springframework.boot
artifactId=spring-boot-starter-web
version=3.2.0
"""
        entry = FirmwareAnalysisEngine._parse_pom_properties(content, "pom.properties")
        assert entry is not None
        assert entry["name"] == "org.springframework.boot:spring-boot-starter-web"
        assert entry["version"] == "3.2.0"

    def test_parse_invalid_pom(self):
        """验证无效内容返回 None。"""
        content = "# just a comment\n"
        entry = FirmwareAnalysisEngine._parse_pom_properties(content, "test.properties")
        assert entry is None

    def test_parse_no_version(self):
        """验证无版本号的 pom.properties 返回 'unknown'。"""
        content = """groupId=com.example
artifactId=test-lib
"""
        entry = FirmwareAnalysisEngine._parse_pom_properties(content, "test.properties")
        assert entry is not None
        assert entry["name"] == "com.example:test-lib"
        assert entry["version"] == "unknown"


class TestManifestParsing:
    """MANIFEST.MF 解析测试。"""

    def test_parse_basic_manifest(self):
        """验证基本 MANIFEST.MF 解析。"""
        content = """Manifest-Version: 1.0
Bundle-Name: TestBundle
Bundle-Version: 1.2.3
"""
        components = FirmwareAnalysisEngine._parse_manifest(content)
        bundle_comps = [c for c in components if c["name"] == "TestBundle"]
        assert len(bundle_comps) == 1
        assert bundle_comps[0]["version"] == "1.2.3"

    def test_parse_import_package(self):
        """验证 Import-Package 解析。"""
        content = """Manifest-Version: 1.0
Import-Package: org.osgi.framework;version="1.8.0",
 org.slf4j;version="1.7.30"
Bundle-Name: MyBundle
Bundle-Version: 2.0
"""
        components = FirmwareAnalysisEngine._parse_manifest(content)
        # 应该有 3 个组件: MyBundle + 2 个 Import-Package
        names = [c["name"] for c in components]
        assert any("org.osgi.framework" in n for n in names)
        assert any("org.slf4j" in n for n in names)
        assert any("MyBundle" in n for n in names)

    def test_parse_implementation_version(self):
        """验证 Implementation-Version 作为版本回退。"""
        content = """Manifest-Version: 1.0
Implementation-Title: MyApp
Implementation-Version: 3.1.0
"""
        components = FirmwareAnalysisEngine._parse_manifest(content)
        app_comps = [c for c in components if c["name"] == "MyApp"]
        assert len(app_comps) == 1
        assert app_comps[0]["version"] == "3.1.0"


class TestJavaPackageMatching:
    """Java 包名特征匹配测试。"""

    def test_match_log4j(self):
        """验证 log4j 包名匹配。"""
        packages = {
            "org.apache.logging.log4j.core",
            "org.apache.logging.log4j.spi",
        }
        components = FirmwareAnalysisEngine._match_java_packages(packages)
        names = [c["name"] for c in components]
        assert "log4j" in names

    def test_match_spring(self):
        """验证 Spring 包名匹配。"""
        packages = {
            "org.springframework.boot.autoconfigure",
            "org.springframework.context.annotation",
        }
        components = FirmwareAnalysisEngine._match_java_packages(packages)
        names = [c["name"] for c in components]
        assert "spring-framework" in names

    def test_match_multiple_libs(self):
        """验证同时匹配多个库。"""
        packages = {
            "com.fasterxml.jackson.databind",
            "io.netty.buffer",
            "org.apache.commons.lang3",
        }
        components = FirmwareAnalysisEngine._match_java_packages(packages)
        names = [c["name"] for c in components]
        assert "jackson" in names
        assert "netty" in names
        assert "commons-*" in names

    def test_no_match(self):
        """验证不匹配时返回空列表。"""
        packages = {"com.mycompany.custom"}
        components = FirmwareAnalysisEngine._match_java_packages(packages)
        assert len(components) == 0


class TestJarWarIntegration:
    """JAR/WAR 完整分析集成测试。"""

    def test_analyze_simple_jar(self):
        """验证简单 JAR 分析。"""
        import io, zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nBundle-Name: TestJar\nBundle-Version: 1.0\n")
            zf.writestr("META-INF/maven/com.example/test-lib/pom.properties",
                         "groupId=com.example\nartifactId=test-lib\nversion=2.0.0\n")
            zf.writestr("com/example/Main.class", b"\xca\xfe\xba\xbe")
            zf.writestr("com/example/Helper.class", b"\xca\xfe\xba\xbe")

        with tempfile.TemporaryDirectory() as tmpdir:
            jar_path = Path(tmpdir) / "test.jar"
            jar_path.write_bytes(buf.getvalue())

            engine = FirmwareAnalysisEngine()
            result = engine.analyze(str(jar_path))
            engine.cleanup()

            assert result["firmware"]["type"] in ("jar", "war")
            assert len(result["components"]) >= 2  # Maven + Bundle

            names = [c["name"] for c in result["components"]]
            assert any("com.example:test-lib" in n for n in names)
            assert any("TestJar" in n for n in names)

    def test_analyze_spring_boot_jar(self):
        """验证 Spring Boot Fat JAR 分析（可解析出 log4j 等依赖）。"""
        import io, zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("META-INF/MANIFEST.MF",
                         "Manifest-Version: 1.0\nStart-Class: com.example.App\n")
            zf.writestr("META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties",
                         "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.17.1\n")
            zf.writestr("META-INF/maven/org.springframework.boot/spring-boot-starter/pom.properties",
                         "groupId=org.springframework.boot\nartifactId=spring-boot-starter\nversion=3.2.0\n")
            zf.writestr("org/apache/logging/log4j/core/Logger.class", b"\xca\xfe\xba\xbe")

        with tempfile.TemporaryDirectory() as tmpdir:
            jar_path = Path(tmpdir) / "app.jar"
            jar_path.write_bytes(buf.getvalue())

            engine = FirmwareAnalysisEngine()
            result = engine.analyze(str(jar_path))
            engine.cleanup()

            names = [c["name"] for c in result["components"]]
            assert any("log4j-core" in n for n in names)
            # log4j-core 版本应为 2.17.1
            log4j = [c for c in result["components"] if "log4j-core" in c["name"]]
            assert log4j[0]["version"] == "2.17.1" if log4j else True

    def test_engine_handles_non_jar(self):
        """验证非 JAR 文件仍走固件分析路径。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            text_path = Path(tmpdir) / "readme.txt"
            text_path.write_text("Hello, world!")

            engine = FirmwareAnalysisEngine()
            result = engine.analyze(str(text_path))
            engine.cleanup()

            assert result["firmware"]["type"] == "unknown"
