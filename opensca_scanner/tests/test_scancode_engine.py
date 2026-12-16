"""代码克隆检测引擎测试。"""

import tempfile
from pathlib import Path

from opensca_scanner.core.aggregator.result_merger import ResultMerger
from opensca_scanner.core.engines.scancode_engine import CodeCloneEngine


class TestCodeCloneEngine:
    """代码克隆检测引擎单元测试。"""

    def test_analyze_mock(self):
        """验证 mock 模式的基本输出结构。"""
        engine = CodeCloneEngine()
        result = engine.analyze_mock()

        assert "clones" in result
        assert "method" in result
        assert "stats" in result
        assert result["method"] == "mock"
        # FP-CLONE-01：license_header 样例已从 mock 输出移除（许可证头不是克隆）
        assert len(result["clones"]) == 2
        assert result["stats"]["clones_found"] == 2

    def test_mock_clone_fields(self):
        """验证 mock 克隆结果的字段完整性。"""
        engine = CodeCloneEngine()
        result = engine.analyze_mock()

        for clone in result["clones"]:
            assert "component_name" in clone
            assert "match_type" in clone
            assert "file_path" in clone
            assert "confidence" in clone
            assert "description" in clone
            assert "evidence" in clone

    def test_license_header_apache_opt_in_only(self):
        """FP-CLONE-01：许可证头检测默认关闭，显式 opt-in 后仍可用于诊断。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            # 创建包含 Apache 2.0 头文件的源文件
            src_file = Path(tmpdir) / "test.py"
            src_file.write_text(
                "# Licensed under the Apache License, Version 2.0\n"
                "# See http://www.apache.org/licenses/LICENSE-2.0\n"
                "def foo():\n"
                "    pass\n"
            )

            # 默认配置：不再产出任何"克隆"发现
            default_engine = CodeCloneEngine(enable_minhash=False)
            default_result = default_engine.analyze(tmpdir)
            assert default_result["clones"] == []

            # 显式 opt-in：仅诊断用途，仍可定位许可证头
            engine = CodeCloneEngine(
                enable_minhash=False,
                enable_header_check=True,
            )
            result = engine.analyze(tmpdir)

            # 应该检测到 Apache-2.0 头文件
            apache_clones = [
                c for c in result["clones"]
                if "apache-2.0" in c["component_name"].lower()
            ]
            assert len(apache_clones) >= 1
            assert result["method"] == "header"

    def test_license_header_gpl(self):
        """验证许可证头文件 GPL-3.0 检测（显式 opt-in 模式）。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            src_file = Path(tmpdir) / "test.c"
            src_file.write_text(
                "// GNU General Public License version 3\n"
                "#include <stdio.h>\n"
                "int main() { return 0; }\n"
            )

            engine = CodeCloneEngine(
                enable_minhash=False,
                enable_header_check=True,
            )
            result = engine.analyze(tmpdir)

            gpl_clones = [
                c for c in result["clones"]
                if "gpl-3.0" in c["component_name"].lower()
            ]
            assert len(gpl_clones) >= 1

    def test_license_header_mit(self):
        """验证 MIT 许可证头文件检测（显式 opt-in 模式）。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            src_file = Path(tmpdir) / "helper.js"
            src_file.write_text(
                "// MIT License\n"
                "// Permission is hereby granted, free of charge\n"
                "function helper() { return 42; }\n"
            )

            engine = CodeCloneEngine(
                enable_minhash=False,
                enable_header_check=True,
            )
            result = engine.analyze(tmpdir)

            mit_clones = [
                c for c in result["clones"]
                if "mit" in c["component_name"].lower()
            ]
            assert len(mit_clones) >= 1

    def test_empty_project(self):
        """验证空项目返回空结果。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = CodeCloneEngine(enable_minhash=False, enable_header_check=False)
            result = engine.analyze(tmpdir)
            assert len(result["clones"]) == 0
            assert result["stats"]["clones_found"] == 0

    def test_collect_source_files(self):
        """验证源文件收集功能。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            # 创建测试文件
            (Path(tmpdir) / "main.py").write_text("print('hello')")
            (Path(tmpdir) / "utils.js").write_text("const x = 1;")
            (Path(tmpdir) / "data.json").write_text('{"key": "val"}')
            (Path(tmpdir) / "README.md").write_text("# docs")

            # 创建排除目录
            node_modules = Path(tmpdir) / "node_modules"
            node_modules.mkdir()
            (node_modules / "lodash.js").write_text("module.exports = {};")

            engine = CodeCloneEngine()
            files = engine._collect_source_files(tmpdir)

            paths = [str(f) for f in files]
            assert any("main.py" in p for p in paths)
            assert any("utils.js" in p for p in paths)
            # node_modules 中的文件应被排除
            assert not any("node_modules" in p for p in paths)
            # README.md 不是源码扩展名，应被排除（除非已明确列出）
            assert not any("README.md" in p for p in paths)

    def test_detector_is_available(self):
        """验证 is_available 返回 True（至少 minhash 或 header 可用）。"""
        engine = CodeCloneEngine()
        assert engine.is_available()

    def test_minhash_compute(self):
        """验证 MinHash 签名计算。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            test_file = Path(tmpdir) / "test.py"
            test_file.write_text("def hello():\n    print('hello world')\n    return 42\n")

            engine = CodeCloneEngine()
            sig = engine._compute_minhash(str(test_file))
            assert sig is not None
            assert len(sig) > 0
            # 签名为固定长度的整数集合
            assert all(isinstance(s, int) for s in sig)


class TestResultMergerCodeClone:
    """ResultMerger 代码克隆发现转换测试。"""

    def setup_method(self):
        self.merger = ResultMerger()

        class MockCalculator:
            risk_base_scores = {"vulnerability.cvss_7_9": 70}

        self.calculator = MockCalculator()

    def test_merge_to_findings_code_clone_basic(self):
        """FP-CLONE-01：license_header 输入不再产出 code_clone 发现（防御性跳过）。"""
        clone_data = [
            {
                "component_name": "apache-2.0",
                "component_version": "",
                "match_type": "license_header",
                "file_path": "src/utils.py",
                "confidence": 0.85,
                "description": "检测到 apache-2.0 许可证头文件引用",
                "evidence": "pattern=Licensed under the Apache License",
            }
        ]

        findings = self.merger.merge_to_findings_code_clone(clone_data, self.calculator)
        assert len(findings) == 0

    def test_merge_to_findings_license_header_basic(self):
        """FP-CLONE-01：诊断 opt-in 的许可证头匹配改判为 license 类别。"""
        header_data = [
            {
                "component_name": "mpl-2.0",
                "component_version": "",
                "match_type": "license_header",
                "file_path": "src/utils.py",
                "confidence": 0.6,
                "description": "检测到 mpl-2.0 许可证头文件引用",
                "evidence": "pattern=\\bMPL\\b",
            }
        ]

        findings = self.merger.merge_to_findings_license_header(header_data, self.calculator)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.category == "license"
        assert finding.severity == "info"
        assert finding.rule_id == "LICENSE_HEADER_MPL_2_0"
        assert finding.extra_data["source"] == "code-clone"
        assert finding.extra_data["match_type"] == "license_header"

    def test_merge_to_findings_code_clone_multiple(self):
        """验证多条代码克隆发现转换（license_header 项被跳过，只出克隆）。"""
        clone_data = [
            {
                "component_name": "lodash",
                "component_version": "4.17.21",
                "match_type": "minhash_fingerprint",
                "file_path": "src/lib/clone.js",
                "confidence": 0.72,
                "description": "文件与 lodash 指纹相似",
                "evidence": "minhash_similarity=0.723",
            },
            {
                "component_name": "mit",
                "component_version": "",
                "match_type": "license_header",
                "file_path": "src/lib/clone.js",
                "confidence": 0.65,
                "description": "检测到 MIT 头文件",
                "evidence": "pattern=MIT License",
            },
        ]

        findings = self.merger.merge_to_findings_code_clone(clone_data, self.calculator)
        # FP-CLONE-01：license_header 不再计入 code_clone
        assert len(findings) == 1

        # lodash 的发现应有组件版本
        lodash_finding = findings[0]
        assert lodash_finding.component_name == "clone.js"
        assert lodash_finding.extra_data["clone_version"] == "4.17.21"
        # 置信度 >= 0.7 的 minhash 应为 medium
        assert lodash_finding.severity == "medium"

    def test_merge_to_findings_code_clone_empty(self):
        """验证空数据返回空列表。"""
        findings = self.merger.merge_to_findings_code_clone([], self.calculator)
        assert len(findings) == 0

    def test_intra_project_clone_severity(self):
        """验证项目内克隆的严重级别为 info。"""
        clone_data = [
            {
                "component_name": "test.py",
                "component_version": "",
                "match_type": "intra_project_clone",
                "file_path": "/a/test.py ↔ /b/test.py",
                "confidence": 0.85,
                "description": "项目内文件克隆",
                "evidence": "minhash_similarity=0.85",
            }
        ]

        findings = self.merger.merge_to_findings_code_clone(clone_data, self.calculator)
        assert len(findings) == 1
        assert findings[0].severity == "info"

    def test_code_clone_severity_method(self):
        """测试 _code_clone_severity 的严重级别映射。"""
        assert ResultMerger._code_clone_severity("license", 0.8) == "medium"
        # FP-CLONE-01：license_header 不再进入 code_clone 流（此处仅锁定
        # 映射函数本身的遗留语义，防御异常调用点）
        assert ResultMerger._code_clone_severity("license_header", 0.9) == "medium"
        assert ResultMerger._code_clone_severity("minhash_fingerprint", 0.8) == "medium"
        assert ResultMerger._code_clone_severity("minhash_fingerprint", 0.5) == "low"
        assert ResultMerger._code_clone_severity("package_ref", 0.9) == "medium"
        assert ResultMerger._code_clone_severity("package_ref_npm", 0.9) == "medium"
        assert ResultMerger._code_clone_severity("intra_project_clone", 0.9) == "info"
        assert ResultMerger._code_clone_severity("unknown", 0.5) == "medium"

    def test_code_clone_recommendation(self):
        """测试修复建议生成。"""
        # 许可证
        rec = ResultMerger._code_clone_recommendation("apache-2.0", "", "license_header")
        assert "apache-2.0" in rec

        # MinHash 有版本
        rec = ResultMerger._code_clone_recommendation("lodash", "4.17.21", "minhash_fingerprint")
        assert "lodash@4.17.21" in rec

        # MinHash 无版本
        rec = ResultMerger._code_clone_recommendation("lodash", "", "minhash_fingerprint")
        assert "lodash" in rec

        # 包引用
        rec = ResultMerger._code_clone_recommendation("express", "4.0", "package_ref")
        assert "express@4.0" in rec

        # 内克隆
        rec = ResultMerger._code_clone_recommendation("test.py", "", "intra_project_clone")
        assert "公共模块" in rec
