"""CodeClone 误报治理（2026-12-16）单元测试。

背景（真实 DB 数据，source='code-clone' 共 749 条，剔除 perf 项目 64 条）：
- 150 条 CODE_CLONE_MPL_2_0 medium：许可证头文件正则匹配被当作"代码克隆"上报；
- 400+ 条 *_YAML / *_JSON info：结构雷同的纯配置文件互相"相似"，刷屏级噪声。

口径（docs/superpowers/specs/2026-12-16-codeclone-fp.md）：
- 许可证合规是 licenseCheck/license_resolver 链路的职责，clone 引擎默认
  不再产出 license_header 发现（可显式 opt-in，且 opt-in 时仅用于诊断，
  仍不得进入 code_clone 类别上报——由 stage 合并层过滤）；
- 纯配置文件（yaml/yml/json/xml/toml/cfg/conf/ini）默认不参与项目内克隆
  指纹采样，可用 clone_include_config_files=True 恢复旧行为；
- 真源码（.py/.js/...）的克隆检测行为不变。
"""

from opensca_scanner.core.engines.scancode_engine import CodeCloneEngine


class TestLicenseHeaderNotClone:
    """license-header 路径默认关闭：许可证头不得再变成 CODE_CLONE_* 发现。"""

    def test_mpl_header_yields_no_clone_by_default(self, tmp_path):
        (tmp_path / "licensed.py").write_text(
            "// SPDX-License-Identifier: MPL-2.0\n"
            "// This Source Code Form is subject to the terms of the Mozilla Public License\n"
            "const x = 1;\n",
            encoding="utf-8",
        )
        engine = CodeCloneEngine(enable_minhash=False)
        result = engine.analyze(str(tmp_path))
        assert result["clones"] == []
        assert result["stats"]["clones_found"] == 0

    def test_license_header_check_disabled_by_default(self):
        engine = CodeCloneEngine()
        assert engine.enable_header_check is False

    def test_opt_in_still_finds_license_headers(self, tmp_path):
        (tmp_path / "licensed.py").write_text(
            "// SPDX-License-Identifier: MPL-2.0\nconst x = 1;\n", encoding="utf-8"
        )
        engine = CodeCloneEngine(enable_minhash=False, enable_header_check=True)
        result = engine.analyze(str(tmp_path))
        assert any(c["match_type"] == "license_header" for c in result["clones"])

    def test_analyze_mock_contains_no_license_header_clone(self):
        result = CodeCloneEngine().analyze_mock()
        assert all(c["match_type"] != "license_header" for c in result["clones"])


class TestConfigCloneSuppression:
    """纯配置文件默认不参与项目内克隆采样；真源码行为不变。"""

    @staticmethod
    def _write_similar_yaml(tmp_path, count=12):
        # 近乎相同的样板配置（真实世界 YAML 噪声形态：同模板不同实例），
        # 仅末行不同——旧行为下相似度接近 1.0，必然互相判为克隆。
        boilerplate = "\n".join(
            f"service_{j}:\n  image: registry.local/svc-{j}:1.0\n  replicas: 2\n  port: {8000 + j}"
            for j in range(15)
        )
        for i in range(count):
            (tmp_path / f"config_{i}.yaml").write_text(
                boilerplate + f"\ninstance: {i}\n", encoding="utf-8"
            )

    def test_similar_yaml_files_not_cloned_by_default(self, tmp_path):
        self._write_similar_yaml(tmp_path)
        # 前置：确认旧行为下这些 YAML 确实会被判克隆（opt-in 采样时）
        optin = CodeCloneEngine(clone_include_config_files=True)
        assert any(
            c["match_type"] == "intra_project_clone"
            for c in optin.analyze(str(tmp_path))["clones"]
        ), "夹具必须足够相似，否则测试无效"
        engine = CodeCloneEngine()
        result = engine.analyze(str(tmp_path))
        assert result["clones"] == []

    def test_opt_in_restores_config_clone_detection(self, tmp_path):
        body = "\n".join(f"line_{i} = {i}" for i in range(200)) + "\n"
        for i in range(12):
            (tmp_path / f"config_{i}.yaml").write_text(body, encoding="utf-8")
        engine = CodeCloneEngine(clone_include_config_files=True)
        result = engine.analyze(str(tmp_path))
        assert any(c["match_type"] == "intra_project_clone" for c in result["clones"])

    def test_similar_python_files_still_cloned_by_default(self, tmp_path):
        body = "\n".join(f"line_{i} = {i}" for i in range(200)) + "\n"
        (tmp_path / "a.py").write_text(body, encoding="utf-8")
        (tmp_path / "b.py").write_text(body, encoding="utf-8")
        engine = CodeCloneEngine()
        result = engine.analyze(str(tmp_path))
        assert any(c["match_type"] == "intra_project_clone" for c in result["clones"])

    def test_collect_source_files_default_excludes_config(self, tmp_path):
        (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
        (tmp_path / "conf.yaml").write_text("k: v\n", encoding="utf-8")
        (tmp_path / "data.json").write_text("{}\n", encoding="utf-8")
        files = CodeCloneEngine()._collect_source_files(str(tmp_path), apply_caps=True)
        names = [f.name for f in files]
        assert names == ["a.py"]


class TestCodeCloneStageMerge:
    """Stage 合并层：license_header 不进 code_clone，opt-in 时改判 license。"""

    @staticmethod
    def _stage_and_ctx(clones):
        from opensca_scanner.core.engine_stages.inline_stages import CodeCloneStage

        class MockCalculator:
            risk_base_scores = {"vulnerability.cvss_7_9": 70}

        class Ctx:
            calculator = MockCalculator()
            all_findings = []

        stage = CodeCloneStage.__new__(CodeCloneStage)
        stage.merge({"clones": clones, "method": "header"}, Ctx())
        return Ctx.all_findings

    def test_stage_merge_license_header_only_yields_license_findings(self):
        findings = self._stage_and_ctx([
            {
                "component_name": "mpl-2.0",
                "match_type": "license_header",
                "file_path": "src/a.js",
                "confidence": 0.6,
                "description": "检测到 mpl-2.0 许可证头文件引用",
                "evidence": "pattern=\\bMPL\\b",
            }
        ])
        assert len(findings) == 1
        assert findings[0].category == "license"
        assert findings[0].rule_id == "LICENSE_HEADER_MPL_2_0"
        assert findings[0].extra_data["source"] == "code-clone"

    def test_stage_merge_mixed_keeps_clones_and_reclassifies_headers(self):
        findings = self._stage_and_ctx([
            {
                "component_name": "a.py",
                "match_type": "intra_project_clone",
                "file_path": "/p/a.py ↔ /p/b.py",
                "confidence": 0.9,
                "description": "项目内文件克隆 (相似度: 90%)",
                "evidence": "minhash_similarity=0.900",
            },
            {
                "component_name": "mpl-2.0",
                "match_type": "license_header",
                "file_path": "src/a.js",
                "confidence": 0.6,
                "description": "检测到 mpl-2.0 许可证头文件引用",
                "evidence": "pattern=\\bMPL\\b",
            },
        ])
        by_rule = {f.rule_id for f in findings}
        assert by_rule == {"CODE_CLONE_A_PY", "LICENSE_HEADER_MPL_2_0"}
        clone_f = next(f for f in findings if f.rule_id == "CODE_CLONE_A_PY")
        assert clone_f.category == "code_clone"
        assert clone_f.severity == "info"
