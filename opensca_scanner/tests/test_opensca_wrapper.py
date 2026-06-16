"""OpenSCAWrapper 封装单元测试。"""

from pathlib import Path

from opensca_scanner.cli.opensca_wrapper import OpenSCAWrapper


class TestOpenSCAWrapperMock:
    """OpenSCAWrapper mock 模式测试。"""

    def test_mock_mode_returns_dict(self, mock_opensca_wrapper: OpenSCAWrapper):
        """测试 mock 模式返回有效 JSON 字典。"""
        result = mock_opensca_wrapper.scan("/fake/project")
        assert isinstance(result, dict)
        assert "info" in result
        assert "depends" in result

    def test_mock_mode_empty_result(self, mock_opensca_wrapper: OpenSCAWrapper):
        """测试无 demo 文件时返回空结果。"""
        result = mock_opensca_wrapper.scan("/fake/project")
        assert result["info"]["tool"] == "opensca-cli"
        assert result["info"]["version"] == "mock"
        assert result["depends"] == []

    def test_mock_mode_with_demo_file(self):
        """测试传入 demo 文件路径时加载该文件内容。"""
        fixtures_dir = Path(__file__).parent / "fixtures"
        demo_path = str(fixtures_dir / "db_demo.json")

        wrapper = OpenSCAWrapper(
            cli_path="opensca-cli",
            timeout=30,
            mock=True,
            db_demo_path=demo_path,
        )
        result = wrapper.scan("/fake/project")
        assert isinstance(result, dict)
        assert "info" in result
        assert "depends" in result

        # 验证组件被正确加载
        assert len(result["depends"]) > 0
        # 验证组件名称来自 demo 数据
        assert result["depends"][0]["name"] == "log4j-core"

    def test_generate_sbom_mock(self, mock_opensca_wrapper: OpenSCAWrapper):
        """测试 mock 模式下 generate_sbom 返回字典。"""
        result = mock_opensca_wrapper.generate_sbom("/fake/project")
        assert isinstance(result, dict)
        assert "info" in result

    def test_cli_exec_format_error_falls_back_to_mock(self, tmp_path, monkeypatch):
        """测试 CLI 格式不兼容时回退 mock 模式。"""
        cli_path = tmp_path / "opensca-cli"
        cli_path.write_text("not a linux binary", encoding="utf-8")

        def fake_run(*args, **kwargs):
            raise OSError(8, "Exec format error")

        monkeypatch.setattr("subprocess.run", fake_run)
        wrapper = OpenSCAWrapper(cli_path=str(cli_path), mock=False)

        result = wrapper.scan(str(tmp_path))

        assert result["info"]["version"] == "mock"
        assert result["depends"] == []
